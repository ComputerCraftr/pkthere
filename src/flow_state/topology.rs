use crate::atomic_core::AtomicU64Authority;
use crate::atomic_core::ClosedEpochGateV1;
use crate::atomic_core::ClosingEpochGateV1;
use crate::atomic_core::EpochGateOwnerV1;
use crate::atomic_core::EpochGatePhase::Closed as GatePhaseClosed;
use crate::atomic_core::EpochGatePhase::Closing;
use crate::atomic_core::EpochGatePhase::Open;
use crate::atomic_core::EpochGateTransitionError::Changed as GateTransitionChanged;
use crate::atomic_core::EpochGateTransitionError::Closed as GateTransitionClosed;
use crate::atomic_core::EpochGateTransitionError::EpochExhausted as GateTransitionEpochExhausted;
use crate::atomic_core::EpochLanePermit;
use crate::atomic_core::EpochRefreshError::Admission;
use crate::atomic_core::EpochRefreshError::Changed as RefreshChanged;
use crate::atomic_core::LaneAdmissionError::Closed as LaneClosed;
use crate::atomic_core::LaneAdmissionError::EpochExhausted as LaneEpochExhausted;
use crate::atomic_core::LaneAdmissionError::Occupied;
use crate::atomic_core::acknowledge_epoch_lane_for_writer;
use crate::atomic_core::acquire_epoch_lane;
use crate::atomic_core::announce_writer;
use crate::atomic_core::close_epoch_gate;
use crate::atomic_core::decode_epoch_gate;
#[cfg(test)]
use crate::atomic_core::epoch_gate_is_closed;
use crate::atomic_core::epoch_lane_idle_for_immediate_close;
use crate::atomic_core::epoch_lane_ready_for_close;
use crate::atomic_core::reacquire_expected_epoch_lane;
use crate::atomic_core::withdraw_writer;
use crate::authority::AuthorityId::FlowRead as FlowReadAuthority;
use crate::authority::AuthorityInstance;
use crate::authority::AuthoritySpec;
use crate::authority::ReviewedSynchronizationOwnerV1;
use crate::authority::clone_shared_owner;
#[cfg(not(test))]
use crate::authority::epoch_lane_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
use crate::authority::{
    AtomicProtocolId, AuthorityAtomic, AuthorityOnceLock, AuthorityScope,
    tags::{FlowRead, FlowWrite},
};
use crate::control_plane::PendingControlWakeProducerV1;
use crate::deferred_observability::DiagnosticLevelV1::Error;
use crate::deferred_observability::DiagnosticReasonV1::FlowTransition;
use crate::deferred_observability::publish_worker_reason;
use crate::flow_state::FlowRuntimeWorkspaceDimensionsV1;
use crate::flow_state::topology_typestate::PreparedTopology as PreparedTopologyState;
use crate::flow_state::topology_typestate::SessionCommittedTopology as SessionCommittedTopologyState;
use crate::flow_state::topology_typestate::SocketTransitionsAppliedTopology as SocketTransitionsAppliedTopologyState;
use crate::net::sock_mgr::transaction_lock::CommittedReservationV1;
use crate::net::sock_mgr::transaction_lock::{ManagerTransactionV1, ReservationError};
use crate::runtime_support::RuntimeFailure;
use crate::runtime_support::fatal_invariant_or_shutdown;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::process_shutdown_requested;
use crate::runtime_support::publish_process_fatal;
use crate::runtime_support::publish_process_fatal_static;
use std::marker::PhantomData;
use std::mem::ManuallyDrop;
use std::num::NonZeroU64;
use std::ops::Deref;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(test)]
use std::time::{Duration, Instant};

#[cfg(test)]
const FLOW_TOPOLOGY_DRAIN_TIMEOUT: Duration = Duration::from_secs(1);
#[cfg(test)]
pub(crate) const DEFAULT_FLOW_READER_LANES: usize = 16;
pub(crate) const FLOW_READER_LANE_BYTES: usize = size_of::<ReaderLane>();

mod parked_publication {
    use super::{FlowTopologyError, ParkedFlowTopologyPublicationV1};
    use std::mem::ManuallyDrop;
    use std::sync::atomic::Ordering;

    impl ParkedFlowTopologyPublicationV1<'_> {
        pub(crate) fn publish(mut self) -> Result<(), FlowTopologyError> {
            let transaction = ManuallyDrop::into_inner(
                self.transaction
                    .take()
                    .ok_or(FlowTopologyError::OwnershipLost)?,
            );
            transaction.finish_parked_publication()
        }
    }

    impl Drop for ParkedFlowTopologyPublicationV1<'_> {
        #[doc = "pkthere-allocation-owner|flow-topology-parked-abandonment-v1|drop"]
        fn drop(&mut self) {
            if let Some(transaction) = &self.transaction {
                transaction
                    .coordinator()
                    .corrupted
                    .store(true, Ordering::Release);
            }
        }
    }
}
#[cfg(test)]
mod test_support {
    use crate::authority::OperationId::TopologyDrain;
    use crate::authority::audited_operation;
    use crate::flow_state::topology::FlowTopologyError;
    use crate::runtime_support::process_shutdown_requested;

    pub(super) fn wait_for_readers(
        topology: &super::FlowTopologyV1,
        transaction: &mut super::FlowTopologyWriteTransactionV1<'_>,
        deadline: std::time::Instant,
    ) -> Result<bool, super::FlowTopologyError> {
        let drain = audited_operation(TopologyDrain);
        let result = 'drain: loop {
            if topology
                .corrupted
                .load(std::sync::atomic::Ordering::Acquire)
            {
                topology.publish_corruption(FlowTopologyError::Poisoned);
                break 'drain Err(FlowTopologyError::Poisoned);
            }
            if process_shutdown_requested() {
                break 'drain Err(FlowTopologyError::Shutdown);
            }
            let acknowledged = match transaction.acknowledge_reader_lanes() {
                Ok(acknowledged) => acknowledged,
                Err(error) => break 'drain Err(error),
            };
            if acknowledged {
                break 'drain transaction.finish_closing().map(|()| true);
            }
            if std::time::Instant::now() >= deadline {
                break 'drain Ok(false);
            }
            std::thread::yield_now();
        };
        drain.terminal_release();
        result
    }
}
#[path = "topology/transaction_core.rs"]
mod transaction_core;
mod transaction_finality {
    use super::{FlowTopologyWriteTransactionV1, TransitionPhase};
    use std::sync::atomic::Ordering;

    impl Drop for FlowTopologyWriteTransactionV1<'_> {
        #[doc = "pkthere-allocation-owner|flow-topology-writer-abandonment-v1|drop"]
        fn drop(&mut self) {
            if self.phase == TransitionPhase::Published {
                return;
            }
            if let Some(coordinator) = self.coordinator.as_deref() {
                coordinator.corrupted.store(true, Ordering::Release);
            }
        }
    }
}
#[path = "topology/transaction_publication.rs"]
mod transaction_publication;
type FlowEpochLanePermit<'a> = EpochLanePermit<
    &'a FlowGateAtomicV1<FlowWrite, AtomicU64>,
    &'a FlowGateAtomicV1<FlowRead, AtomicU64>,
>;

pub(crate) struct FlowGateAtomicV1<Tag: AuthoritySpec, Atomic> {
    inner: AuthorityAtomic<Tag, Atomic>,
    _tag: PhantomData<Tag>,
}

impl<Tag: AuthoritySpec, Atomic> ReviewedSynchronizationOwnerV1 for FlowGateAtomicV1<Tag, Atomic> {}

impl<Tag: AuthoritySpec> FlowGateAtomicV1<Tag, AtomicU64> {
    const fn new_u64(value: u64) -> Self {
        Self {
            inner: AuthorityAtomic::new_u64(value, AtomicProtocolId::FlowGateSnapshot),
            _tag: PhantomData,
        }
    }
}

impl<Tag: AuthoritySpec> FlowGateAtomicV1<Tag, AtomicBool> {
    const fn new_bool(value: bool) -> Self {
        Self {
            inner: AuthorityAtomic::new_bool(value, AtomicProtocolId::FlowGateSnapshot),
            _tag: PhantomData,
        }
    }
}

impl<Tag: AuthoritySpec, Atomic> Deref for FlowGateAtomicV1<Tag, Atomic> {
    type Target = AuthorityAtomic<Tag, Atomic>;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl<Tag: AuthoritySpec> AtomicU64Authority for FlowGateAtomicV1<Tag, AtomicU64> {
    fn load_acquire(&self) -> u64 {
        AtomicU64Authority::load_acquire(&self.inner)
    }

    fn compare_acqrel(&self, current: u64, next: u64) -> Result<u64, u64> {
        AtomicU64Authority::compare_acqrel(&self.inner, current, next)
    }

    fn compare_release(&self, current: u64, next: u64) -> Result<u64, u64> {
        AtomicU64Authority::compare_release(&self.inner, current, next)
    }
}

use super::{FlowReaderLane, FlowTopologyError};

#[repr(align(128))]
struct ReaderLane {
    active_epoch: FlowGateAtomicV1<FlowRead, AtomicU64>,
}

impl ReaderLane {
    const fn new() -> Self {
        Self {
            active_epoch: FlowGateAtomicV1::new_u64(0),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum TransitionPhase {
    Reserved,
    GatesClosed,
    SocketTransitionsApplied,
    ManagerStatePrepared,
    SessionCommitted,
    Parked,
    Published,
    Poisoned,
}

pub(crate) struct FlowTopologyV1 {
    authority_id: u64,
    gate: FlowGateAtomicV1<FlowWrite, AtomicU64>,
    reader_lanes: Box<[ReaderLane]>,
    pending_writers: FlowGateAtomicV1<FlowWrite, AtomicU64>,
    writer_queue: Arc<ManagerTransactionV1<FlowWrite>>,
    control_wake: AuthorityOnceLock<FlowWrite, PendingControlWakeProducerV1>,
    corrupted: FlowGateAtomicV1<FlowWrite, AtomicBool>,
}

#[must_use]
pub(super) enum OwnedFlowTopologyReservationV1 {
    Pending(FlowTopologyWriteTransactionV1<'static>),
    Ready(FlowTopologyWriteTransactionV1<'static>),
}

type FlowTopologyOwnerV1<'a> = super::FlowStateOwnerV1<'a, FlowTopologyV1>;
type FlowWriterReservationV1<'a> = super::FlowReservationOwnerV1<'a, FlowWrite>;

impl EpochGateOwnerV1 for FlowTopologyOwnerV1<'_> {
    type Gate = FlowGateAtomicV1<FlowWrite, AtomicU64>;

    fn epoch_gate(&self) -> &Self::Gate {
        &self.gate
    }

    fn terminal_release(self) {
        drop(self);
    }
}

#[derive(Debug)]
enum FlowEpochGatePermitV1<'a> {
    Closing(ClosingEpochGateV1<FlowTopologyOwnerV1<'a>>),
    Closed(ClosedEpochGateV1<FlowTopologyOwnerV1<'a>>),
}

#[must_use = "topology read ownership must remain live for every borrowed snapshot view"]
pub(crate) struct FlowTopologyReadPermitV1<'a> {
    coordinator: &'a FlowTopologyV1,
    transaction_epoch: u64,
    lane_permit: Option<ManuallyDrop<FlowEpochLanePermit<'a>>>,
    authority: Option<ManuallyDrop<AuthorityScope<FlowRead>>>,
}

#[must_use = "topology writer ownership must publish, roll back, or fail closed"]
pub(crate) struct FlowTopologyWriteTransactionV1<'a> {
    coordinator: Option<ManuallyDrop<FlowTopologyOwnerV1<'a>>>,
    gate_permit: Option<FlowEpochGatePermitV1<'a>>,
    token: NonZeroU64,
    previous_epoch: u64,
    next_epoch: u64,
    phase: TransitionPhase,
    committed_flow_epochs: Option<(u64, u64)>,
    writer_reservation: Option<ManuallyDrop<FlowWriterReservationV1<'a>>>,
    writer_announced: bool,
}

pub(crate) type SocketTransitionsAppliedTopology<'a> = SocketTransitionsAppliedTopologyState<'a>;
pub(crate) type PreparedTopology<'a> = PreparedTopologyState<'a>;
pub(crate) type SessionCommittedTopology<'a> = SessionCommittedTopologyState<'a>;

pub(crate) struct ResetReceipt {
    transaction_token: NonZeroU64,
    expected_flow_epoch: u64,
    resulting_flow_epoch: u64,
}

/// Closed flow-gate ownership parked across asynchronous worker ACK
/// collection. FIFO authority is released before this token is constructed.
#[must_use = "parked topology publication must resume or terminally abandon its writer"]
pub(crate) struct ParkedFlowTopologyPublicationV1<'a> {
    transaction: Option<ManuallyDrop<FlowTopologyWriteTransactionV1<'a>>>,
}

impl FlowTopologyV1 {
    #[cfg(test)]
    pub(crate) fn with_reader_lanes(reader_lanes: usize) -> Self {
        Self::with_reader_lanes_inner(
            FlowRuntimeWorkspaceDimensionsV1::new(1, reader_lanes),
            0x464c_4f57,
        )
    }

    pub(crate) fn from_workspace(dimensions: FlowRuntimeWorkspaceDimensionsV1, owner: u64) -> Self {
        Self::with_reader_lanes_inner(dimensions, owner)
    }

    fn with_reader_lanes_inner(dimensions: FlowRuntimeWorkspaceDimensionsV1, owner: u64) -> Self {
        let reader_lanes = dimensions.reader_lanes();
        let mut lanes = Vec::with_capacity(reader_lanes);
        lanes.resize_with(reader_lanes, ReaderLane::new);
        Self {
            authority_id: owner,
            gate: FlowGateAtomicV1::new_u64(0),
            reader_lanes: lanes.into_boxed_slice(),
            pending_writers: FlowGateAtomicV1::new_u64(0),
            writer_queue: Arc::new(ManagerTransactionV1::new_tagged(owner)),
            control_wake: AuthorityOnceLock::new(),
            corrupted: FlowGateAtomicV1::new_bool(false),
        }
    }

    pub(super) fn install_control_wake(
        &self,
        wake: PendingControlWakeProducerV1,
    ) -> Result<(), RuntimeFailure> {
        self.control_wake.set(wake).map_err(|_| {
            RuntimeFailure::fatal_static("flow topology control wake was installed twice")
        })
    }

    pub(super) fn notify_control_wake(&self) {
        if let Some(wake) = self.control_wake.get() {
            wake.notify();
        }
    }

    #[track_caller]
    pub(crate) fn try_read_lane(
        &self,
        lane: FlowReaderLane,
    ) -> Result<FlowTopologyReadPermitV1<'_>, FlowTopologyError> {
        if process_shutdown_requested() {
            return Err(FlowTopologyError::Shutdown);
        }
        self.try_read_lane_internal(lane, None)
    }

    #[track_caller]
    fn try_read_lane_internal(
        &self,
        lane: FlowReaderLane,
        expected_epoch: Option<u64>,
    ) -> Result<FlowTopologyReadPermitV1<'_>, FlowTopologyError> {
        if self.corrupted.load(Ordering::Acquire) {
            self.publish_corruption(FlowTopologyError::Poisoned);
            return Err(FlowTopologyError::Poisoned);
        }
        if self.writer_is_pending() {
            return Err(FlowTopologyError::Busy);
        }
        let Some(reader_lane) = self.reader_lanes.get(lane.0) else {
            return Err(self.corrupt(FlowTopologyError::ReaderCountExhausted));
        };
        let admission = match expected_epoch {
            Some(expected) => {
                reacquire_expected_epoch_lane(&self.gate, &reader_lane.active_epoch, expected)
                    .map_err(|error| match error {
                        Admission(error) => error,
                        RefreshChanged { .. } => LaneClosed,
                    })
            }
            None => acquire_epoch_lane(&self.gate, &reader_lane.active_epoch),
        };
        let permit = match admission {
            Ok(permit) => permit,
            Err(LaneClosed) => {
                return Err(FlowTopologyError::Busy);
            }
            Err(Occupied) => {
                return Err(self.corrupt(FlowTopologyError::OwnershipLost));
            }
            Err(LaneEpochExhausted) => {
                return Err(self.corrupt(FlowTopologyError::EpochExhausted));
            }
        };
        let epoch = permit.epoch();
        if self.writer_is_pending() {
            permit.release().unwrap_or_else(|error| {
                fatal_invariant_or_shutdown(format_args!(
                    "flow read permit release failed while yielding to a writer: {error:?}"
                ))
            });
            return Err(FlowTopologyError::Busy);
        }
        let authority_result = AuthorityScope::enter(AuthorityInstance {
            id: FlowReadAuthority,
            flow: self.authority_id,
            direction: (lane.0 & 1).to_le_bytes()[0],
            kind: 0,
            session: 0,
        });
        let authority = match authority_result {
            Ok(authority) => authority,
            Err(error) => {
                permit.release().unwrap_or_else(|release_error| {
                    fatal_invariant_or_shutdown(format_args!(
                        "flow read permit release failed after authority-order violation: {release_error:?}"
                    ))
                });
                fatal_invariant_or_shutdown(format_args!(
                    "flow read authority order was violated: {error}"
                ))
            }
        };
        Ok(FlowTopologyReadPermitV1 {
            coordinator: self,
            transaction_epoch: epoch,
            lane_permit: Some(ManuallyDrop::new(permit)),
            authority: Some(ManuallyDrop::new(authority)),
        })
    }

    #[cfg(test)]
    pub(crate) fn reserve_until(
        &self,
        outer_deadline: Instant,
    ) -> Result<FlowTopologyWriteTransactionV1<'_>, FlowTopologyError> {
        self.reserve_until_inner(outer_deadline, None)
    }

    #[cfg(test)]
    pub(crate) fn reserve_until_with_runtime_wake<'a>(
        &'a self,
        outer_deadline: Instant,
        runtime: &'a super::FlowRuntimeStateV1,
    ) -> Result<FlowTopologyWriteTransactionV1<'a>, FlowTopologyError> {
        self.reserve_until_inner(outer_deadline, Some(runtime))
    }

    pub(crate) fn try_reserve_with_runtime_wake<'a>(
        &'a self,
        runtime: &'a super::FlowRuntimeStateV1,
    ) -> Result<FlowTopologyWriteTransactionV1<'a>, FlowTopologyError> {
        if self.corrupted.load(Ordering::Acquire) {
            return Err(FlowTopologyError::Poisoned);
        }
        self.announce_writer()?;
        let writer_reservation = match self.writer_queue.try_reserve() {
            Ok(reservation) => reservation,
            Err(error) => {
                self.withdraw_writer()?;
                return Err(self.map_reservation_error(error));
            }
        };
        if let Err(error) = self.ensure_lanes_idle_for_immediate_close() {
            self.finish_unstarted_writer(FlowWriterReservationV1::Borrowed(writer_reservation))?;
            return Err(error);
        }
        let coordinator = FlowTopologyOwnerV1::Borrowed(self);
        let closed = match close_epoch_gate(coordinator.duplicate_for_bound_permit()) {
            Ok(closed) => closed,
            Err(GateTransitionEpochExhausted) => {
                self.finish_unstarted_writer(FlowWriterReservationV1::Borrowed(
                    writer_reservation,
                ))?;
                return Err(self.corrupt(FlowTopologyError::EpochExhausted));
            }
            Err(GateTransitionClosed | GateTransitionChanged) => {
                self.finish_unstarted_writer(FlowWriterReservationV1::Borrowed(
                    writer_reservation,
                ))?;
                return Err(FlowTopologyError::Busy);
            }
        };
        let mut transaction = FlowTopologyWriteTransactionV1 {
            coordinator: Some(ManuallyDrop::new(coordinator)),
            token: writer_reservation.ticket(),
            previous_epoch: closed.previous_epoch(),
            next_epoch: closed.next_epoch(),
            gate_permit: Some(FlowEpochGatePermitV1::Closing(closed)),
            phase: TransitionPhase::Reserved,
            committed_flow_epochs: None,
            writer_reservation: Some(ManuallyDrop::new(FlowWriterReservationV1::Borrowed(
                writer_reservation,
            ))),
            writer_announced: true,
        };
        runtime.notify_worker_wakes();
        match transaction.acknowledge_reader_lanes() {
            Ok(true) => transaction.finish_closing()?,
            Ok(false) => {
                transaction.cancel_closing()?;
                return Err(FlowTopologyError::Busy);
            }
            Err(error) => {
                transaction.fail_closed_after_drain_timeout();
                return Err(error);
            }
        }
        Ok(transaction)
    }

    /// Closes and owns this topology writer across control-plane event-loop
    /// turns. The returned transaction executes the same phase methods as the
    /// borrowed form; only coordinator lifetime ownership differs.
    pub(crate) fn try_reserve_owned_with_runtime_wake(
        self: &Arc<Self>,
        runtime: &super::FlowRuntimeStateV1,
    ) -> Result<FlowTopologyWriteTransactionV1<'static>, FlowTopologyError> {
        if self.corrupted.load(Ordering::Acquire) {
            return Err(FlowTopologyError::Poisoned);
        }
        self.announce_writer()?;
        let writer_reservation = match self.writer_queue.try_reserve_owned() {
            Ok(reservation) => reservation,
            Err(error) => {
                self.withdraw_writer()?;
                return Err(self.map_reservation_error(error));
            }
        };
        if let Err(error) = self.ensure_lanes_idle_for_immediate_close() {
            self.finish_unstarted_writer(FlowWriterReservationV1::Owned(writer_reservation))?;
            return Err(error);
        }
        let coordinator = FlowTopologyOwnerV1::Owned(clone_shared_owner(self));
        let closed = match close_epoch_gate(coordinator.duplicate_for_bound_permit()) {
            Ok(closed) => closed,
            Err(GateTransitionEpochExhausted) => {
                self.finish_unstarted_writer(FlowWriterReservationV1::Owned(writer_reservation))?;
                return Err(self.corrupt(FlowTopologyError::EpochExhausted));
            }
            Err(GateTransitionClosed | GateTransitionChanged) => {
                self.finish_unstarted_writer(FlowWriterReservationV1::Owned(writer_reservation))?;
                return Err(FlowTopologyError::Busy);
            }
        };
        let token = writer_reservation.ticket();
        let mut transaction = FlowTopologyWriteTransactionV1 {
            coordinator: Some(ManuallyDrop::new(coordinator)),
            token,
            previous_epoch: closed.previous_epoch(),
            next_epoch: closed.next_epoch(),
            gate_permit: Some(FlowEpochGatePermitV1::Closing(closed)),
            phase: TransitionPhase::Reserved,
            committed_flow_epochs: None,
            writer_reservation: Some(ManuallyDrop::new(FlowWriterReservationV1::Owned(
                writer_reservation,
            ))),
            writer_announced: true,
        };
        runtime.notify_worker_wakes();
        match transaction.acknowledge_reader_lanes() {
            Ok(true) => transaction.finish_closing()?,
            Ok(false) => {
                transaction.cancel_closing()?;
                return Err(FlowTopologyError::Busy);
            }
            Err(error) => {
                transaction.fail_closed_after_drain_timeout();
                return Err(error);
            }
        }
        Ok(transaction)
    }

    /// Begins an asynchronous control-plane writer reservation. The pending
    /// token keeps the gate closing and retains the unique FIFO owner while
    /// admitted readers drain; it is never reconstructed from scalar state.
    pub(super) fn begin_reserve_owned_with_runtime_wake(
        self: &Arc<Self>,
        runtime: &super::FlowRuntimeStateV1,
    ) -> Result<OwnedFlowTopologyReservationV1, FlowTopologyError> {
        if self.corrupted.load(Ordering::Acquire) {
            return Err(FlowTopologyError::Poisoned);
        }
        self.announce_writer()?;
        let writer_reservation = match self.writer_queue.try_reserve_owned() {
            Ok(reservation) => reservation,
            Err(error) => {
                self.withdraw_writer()?;
                return Err(self.map_reservation_error(error));
            }
        };
        if let Err(error) = self.ensure_lanes_ready_for_close() {
            self.finish_unstarted_writer(FlowWriterReservationV1::Owned(writer_reservation))?;
            return Err(error);
        }
        let coordinator = FlowTopologyOwnerV1::Owned(clone_shared_owner(self));
        let closed = match close_epoch_gate(coordinator.duplicate_for_bound_permit()) {
            Ok(closed) => closed,
            Err(GateTransitionEpochExhausted) => {
                self.finish_unstarted_writer(FlowWriterReservationV1::Owned(writer_reservation))?;
                return Err(self.corrupt(FlowTopologyError::EpochExhausted));
            }
            Err(GateTransitionClosed | GateTransitionChanged) => {
                self.finish_unstarted_writer(FlowWriterReservationV1::Owned(writer_reservation))?;
                return Err(FlowTopologyError::Busy);
            }
        };
        let mut transaction = FlowTopologyWriteTransactionV1 {
            coordinator: Some(ManuallyDrop::new(coordinator)),
            token: writer_reservation.ticket(),
            previous_epoch: closed.previous_epoch(),
            next_epoch: closed.next_epoch(),
            gate_permit: Some(FlowEpochGatePermitV1::Closing(closed)),
            phase: TransitionPhase::Reserved,
            committed_flow_epochs: None,
            writer_reservation: Some(ManuallyDrop::new(FlowWriterReservationV1::Owned(
                writer_reservation,
            ))),
            writer_announced: true,
        };
        runtime.notify_worker_wakes();
        if transaction.acknowledge_reader_lanes()? {
            transaction.finish_closing()?;
            Ok(OwnedFlowTopologyReservationV1::Ready(transaction))
        } else {
            Ok(OwnedFlowTopologyReservationV1::Pending(transaction))
        }
    }

    #[cfg(test)]
    fn reserve_until_inner<'a>(
        &'a self,
        outer_deadline: Instant,
        runtime: Option<&'a super::FlowRuntimeStateV1>,
    ) -> Result<FlowTopologyWriteTransactionV1<'a>, FlowTopologyError> {
        if self.corrupted.load(Ordering::Acquire) {
            self.publish_corruption(FlowTopologyError::Poisoned);
            return Err(FlowTopologyError::Poisoned);
        }
        self.announce_writer()?;
        let writer_reservation = self.writer_queue.reserve_until(outer_deadline);
        let writer_reservation = match writer_reservation {
            Ok(reservation) => reservation,
            Err(error) => {
                self.withdraw_writer()?;
                return Err(self.map_reservation_error(error));
            }
        };
        let token = writer_reservation.ticket();
        let deadline = outer_deadline.min(Instant::now() + FLOW_TOPOLOGY_DRAIN_TIMEOUT);
        loop {
            match self.ensure_lanes_ready_for_close() {
                Ok(()) => {}
                Err(FlowTopologyError::Busy) => {
                    if Instant::now() >= deadline {
                        self.finish_unstarted_writer(FlowWriterReservationV1::Borrowed(
                            writer_reservation,
                        ))?;
                        return Err(FlowTopologyError::TimedOut);
                    }
                    if process_shutdown_requested() {
                        self.finish_unstarted_writer(FlowWriterReservationV1::Borrowed(
                            writer_reservation,
                        ))?;
                        return Err(FlowTopologyError::Shutdown);
                    }
                    std::thread::yield_now();
                    continue;
                }
                Err(error) => {
                    self.finish_unstarted_writer(FlowWriterReservationV1::Borrowed(
                        writer_reservation,
                    ))?;
                    return Err(error);
                }
            }
            let coordinator = FlowTopologyOwnerV1::Borrowed(self);
            match close_epoch_gate(coordinator.duplicate_for_bound_permit()) {
                Ok(closed) => {
                    if let Some(runtime) = runtime {
                        runtime.notify_worker_wakes();
                    }
                    let mut reservation = FlowTopologyWriteTransactionV1 {
                        coordinator: Some(ManuallyDrop::new(coordinator)),
                        token,
                        previous_epoch: closed.previous_epoch(),
                        next_epoch: closed.next_epoch(),
                        gate_permit: Some(FlowEpochGatePermitV1::Closing(closed)),
                        phase: TransitionPhase::Reserved,
                        committed_flow_epochs: None,
                        writer_reservation: Some(ManuallyDrop::new(
                            FlowWriterReservationV1::Borrowed(writer_reservation),
                        )),
                        writer_announced: true,
                    };
                    match test_support::wait_for_readers(self, &mut reservation, deadline) {
                        Ok(true) => {
                            reservation.phase = TransitionPhase::GatesClosed;
                            return Ok(reservation);
                        }
                        Ok(false) => {}
                        Err(error) => {
                            reservation.fail_closed_after_drain_timeout();
                            return Err(error);
                        }
                    }
                    reservation.fail_closed_after_drain_timeout();
                    return Err(self.corrupt(FlowTopologyError::Poisoned));
                }
                Err(GateTransitionEpochExhausted) => {
                    self.finish_unstarted_writer(FlowWriterReservationV1::Borrowed(
                        writer_reservation,
                    ))?;
                    return Err(self.corrupt(FlowTopologyError::EpochExhausted));
                }
                Err(GateTransitionClosed | GateTransitionChanged) => {}
            }
            if Instant::now() >= deadline {
                self.finish_unstarted_writer(FlowWriterReservationV1::Borrowed(
                    writer_reservation,
                ))?;
                return Err(FlowTopologyError::TimedOut);
            }
            if process_shutdown_requested() {
                self.finish_unstarted_writer(FlowWriterReservationV1::Borrowed(
                    writer_reservation,
                ))?;
                return Err(FlowTopologyError::Shutdown);
            }
            std::thread::yield_now();
        }
    }

    fn announce_writer(&self) -> Result<(), FlowTopologyError> {
        announce_writer(&self.pending_writers)
            .map_err(|_| self.corrupt(FlowTopologyError::TokenExhausted))?;
        Ok(())
    }

    fn withdraw_writer(&self) -> Result<(), FlowTopologyError> {
        withdraw_writer(&self.pending_writers)
            .map_err(|_| self.corrupt(FlowTopologyError::OwnershipLost))?;
        Ok(())
    }

    /// A cancelled close intentionally advances the gate generation while an
    /// admitted reader from the preceding generation drains. That reader must
    /// acknowledge the new generation before another close can advance the
    /// gate again; otherwise its consuming permit could no longer release.
    fn ensure_lanes_ready_for_close(&self) -> Result<(), FlowTopologyError> {
        let gate = self.gate.load(Ordering::Acquire);
        let (phase, epoch) =
            decode_epoch_gate(gate).map_err(|_| self.corrupt(FlowTopologyError::EpochExhausted))?;
        if phase != Open {
            return Err(FlowTopologyError::Busy);
        }
        for lane in &self.reader_lanes {
            match epoch_lane_ready_for_close(lane.active_epoch.load(Ordering::Acquire), epoch) {
                Ok(true) => {}
                Ok(false) => return Err(FlowTopologyError::Busy),
                Err(_) => return Err(self.corrupt(FlowTopologyError::OwnershipLost)),
            }
        }
        Ok(())
    }

    /// A nonblocking writer cannot mint a new publication generation and then
    /// return `Busy`: doing so would leave the packed snapshot identity behind
    /// the flow gate. It therefore closes only when every current lane is
    /// already idle. The asynchronous owner uses `ensure_lanes_ready_for_close`
    /// because it retains the closing transaction until active readers drain.
    fn ensure_lanes_idle_for_immediate_close(&self) -> Result<(), FlowTopologyError> {
        let gate = self.gate.load(Ordering::Acquire);
        let (phase, epoch) =
            decode_epoch_gate(gate).map_err(|_| self.corrupt(FlowTopologyError::EpochExhausted))?;
        if phase != Open {
            return Err(FlowTopologyError::Busy);
        }
        for lane in &self.reader_lanes {
            match epoch_lane_idle_for_immediate_close(
                lane.active_epoch.load(Ordering::Acquire),
                epoch,
            ) {
                Ok(true) => {}
                Ok(false) => return Err(FlowTopologyError::Busy),
                Err(_) => return Err(self.corrupt(FlowTopologyError::OwnershipLost)),
            }
        }
        Ok(())
    }

    /// Releases a FIFO owner that could not begin a gate transition.
    ///
    /// A parked irreversible publication deliberately leaves the gate closed
    /// after releasing the FIFO. A later writer may therefore own the FIFO and
    /// still observe `Closed`. That is ordinary contention: dropping the armed
    /// FIFO token would poison the queue and make the parked owner's eventual
    /// ACK completion fail. Consume both ownership records explicitly instead.
    fn finish_unstarted_writer(
        &self,
        writer_reservation: FlowWriterReservationV1<'_>,
    ) -> Result<(), FlowTopologyError> {
        let release = writer_reservation
            .commit()
            .map(CommittedReservationV1::confirm)
            .map_err(|error| self.map_reservation_error(error));
        let withdrawal = self.withdraw_writer();
        release?;
        withdrawal
    }

    #[inline]
    fn writer_is_pending(&self) -> bool {
        self.pending_writers.load(Ordering::Acquire) != 0
    }

    fn map_reservation_error(&self, error: ReservationError) -> FlowTopologyError {
        match error {
            ReservationError::TimedOut => FlowTopologyError::TimedOut,
            ReservationError::QueueFull => FlowTopologyError::QueueFull,
            ReservationError::Shutdown => FlowTopologyError::Shutdown,
            ReservationError::TicketExhausted => self.corrupt(FlowTopologyError::TokenExhausted),
            ReservationError::OwnershipLost | ReservationError::CancellationCorrupted => {
                self.corrupt(FlowTopologyError::OwnershipLost)
            }
        }
    }

    #[cfg(test)]
    fn admission_closed_for_test(&self) -> bool {
        epoch_gate_is_closed(self.gate.load(Ordering::Acquire))
    }

    fn acknowledge_reader_lanes<Owner: EpochGateOwnerV1>(
        &self,
        transition: &ClosingEpochGateV1<Owner>,
    ) -> Result<bool, FlowTopologyError> {
        let mut all_acknowledged = true;
        for lane in &self.reader_lanes {
            match acknowledge_epoch_lane_for_writer(&lane.active_epoch, transition) {
                Ok(true) => {}
                Ok(false) => all_acknowledged = false,
                Err(_) => return Err(self.corrupt(FlowTopologyError::OwnershipLost)),
            }
        }
        Ok(all_acknowledged)
    }

    pub(crate) fn reader_lane_count(&self) -> usize {
        self.reader_lanes.len()
    }

    pub(crate) fn published_epoch(&self) -> u64 {
        let value = self.gate.load(Ordering::Acquire);
        match decode_epoch_gate(value) {
            Ok((Open, generation)) => generation,
            Ok((Closing, generation)) | Ok((GatePhaseClosed, generation)) => {
                generation.saturating_sub(1)
            }
            Err(_) => 0,
        }
    }

    fn corrupt(&self, error: FlowTopologyError) -> FlowTopologyError {
        self.corrupted.store(true, Ordering::Release);
        self.publish_corruption(error);
        error
    }

    fn publish_corruption(&self, error: FlowTopologyError) {
        publish_worker_reason(
            Error,
            FlowTransition,
            [
                error.diagnostic_code(),
                self.authority_id,
                self.gate.load(Ordering::Acquire),
                self.pending_writers.load(Ordering::Acquire),
            ],
        )
        .discard_observational();
        publish_process_fatal(format_args!("flow-topology authority corrupted: {error}"));
    }
}

impl super::FlowRuntimeStateV1 {
    /// The dedicated statistics lane may observe during shutdown, but its
    /// permit and epoch remain confined to this diagnostic projection.
    pub(crate) fn capture_diagnostic_snapshot(
        &self,
    ) -> Result<(bool, super::SessionPoolSnapshot), FlowTopologyError> {
        let lane = self
            .topology
            .reader_lane_count()
            .checked_sub(1)
            .ok_or(FlowTopologyError::ReaderCountExhausted)?;
        let permit = self
            .topology
            .try_read_lane_internal(FlowReaderLane::new(lane), None)?;
        let result = self.admission_snapshot_with_read(&permit).map(|snapshot| {
            (
                snapshot.locked,
                snapshot.session_pool.clone(),
                permit.transaction_epoch(),
            )
        });
        let current = permit.is_current();
        permit.release();
        if !current {
            return Err(FlowTopologyError::Busy);
        }
        let (locked, mut sessions, epoch) = result?;
        self.complete_ready_publication_diagnostics(epoch, &mut sessions)
            .map_err(|()| FlowTopologyError::Busy)?;
        Ok((locked, sessions))
    }
}

impl FlowTopologyReadPermitV1<'_> {
    pub(crate) fn matches_sequence_owner(&self, owner: super::FlowOwnershipIdV1) -> bool {
        self.coordinator.authority_id == owner.get() && self.is_current()
    }

    pub(crate) fn transaction_epoch(&self) -> u64 {
        self.transaction_epoch
    }

    pub(crate) fn is_current(&self) -> bool {
        match decode_epoch_gate(self.coordinator.gate.load(Ordering::Acquire)) {
            Ok((Open, generation)) => generation == self.transaction_epoch,
            Ok((Closing, generation)) | Ok((GatePhaseClosed, generation)) => {
                generation == self.transaction_epoch.saturating_add(1)
            }
            Err(_) => false,
        }
    }

    /// Consumes this exact read authority into its normal terminal release.
    pub(crate) fn release(mut self) {
        let authority = self.authority.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "flow topology read permit lost authority before release",
            )
        });
        ManuallyDrop::into_inner(authority).terminal_release();

        let lane = self.lane_permit.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "flow topology read permit lost its epoch lane before release",
            )
        });
        if ManuallyDrop::into_inner(lane).release().is_err() {
            self.coordinator.corrupted.store(true, Ordering::Release);
            #[cfg(not(test))]
            latch_emergency_failure_code(epoch_lane_emergency_failure_code(3));
            publish_process_fatal_static("flow topology read terminal release lost its epoch lane");
            return;
        }
        if self.coordinator.writer_is_pending()
            && let Some(wake) = self.coordinator.control_wake.get()
        {
            wake.notify();
        }
    }
}

impl Drop for FlowTopologyReadPermitV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-state-topology-flowtopologyreadpermit-drop|drop"]
    fn drop(&mut self) {
        if self.authority.is_some() || self.lane_permit.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(epoch_lane_emergency_failure_code(4));
        }
    }
}

#[cfg(test)]
#[path = "topology/tests.rs"]
mod tests;
