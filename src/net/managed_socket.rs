use crate::atomic_core::ClosedEpochGateV1;
use crate::atomic_core::ClosingEpochGateV1;
use crate::atomic_core::EpochGateOwnerV1;
use crate::atomic_core::EpochLanePermit;
use crate::atomic_core::WorkerSocketOwnershipClaimV1;
use crate::atomic_core::acknowledge_epoch_lane_for_writer;
use crate::atomic_core::epoch_lane_is_active;
use crate::atomic_core::epoch_lane_ready_for_close;
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::AtomicProtocolId::DiagnosticCounter as DiagnosticCounterProtocol;
use crate::authority::AtomicProtocolId::SocketGateAssociation;
use crate::authority::AtomicProtocolId::WorkerSocketIoOwnership;
use crate::authority::AuditedOperationScope;
use crate::authority::AuthorityAtomic;
use crate::authority::AuthorityOnceLock;
use crate::authority::AuthorityScope;
use crate::authority::OperationId::RefcountClone;
use crate::authority::OperationId::RefcountFinalize;
use crate::authority::ReviewedSynchronizationOwnerV1;
#[cfg(not(test))]
use crate::authority::deferred_observation_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::epoch_lane_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::refcount_emergency_failure_code;
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::tags::DiagnosticCounter;
use crate::authority::tags::SocketDescriptor;
use crate::authority::tags::SocketIo;
use crate::authority::tags::SocketTopology;
use crate::flow_state::ControlObservationGuardV1;
use crate::flow_state::ReceivedControlObservationV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::publish_process_fatal_static;
use crate::worker_support::StableSocketTerminalV1;
use pkthere_socket_policy::v1::{PeerVerification, ReceiveSyscall, SocketRole};
use socket2::{SockAddr, Socket};
use std::fmt;
use std::io::{self, IoSlice};
use std::mem::ManuallyDrop;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::time::{Duration, Instant};

#[cfg(unix)]
pub(crate) const DEST_ADDR_REQUIRED: i32 = libc::EDESTADDRREQ;
#[cfg(windows)]
pub(crate) const DEST_ADDR_REQUIRED: i32 = 10039; // WSAEDESTADDRREQ
pub(crate) const SOCKET_IO_LANE_BYTES: usize = size_of::<SocketIoLaneSlot>();
#[cfg(test)]
static TOPOLOGY_RESERVATION_ABANDONMENTS_V1: AtomicU64 = AtomicU64::new(0);

type SocketEpochLanePermit<'socket> = EpochLanePermit<
    &'socket AuthorityAtomic<SocketTopology, AtomicU64>,
    &'socket AuthorityAtomic<SocketIo, AtomicU64>,
>;

pub(crate) fn descriptor_publication_is_transitioning(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::WouldBlock
}

mod association_reservation;

#[cfg(test)]
pub(crate) fn reset_topology_reservation_abandonments_v1() {
    TOPOLOGY_RESERVATION_ABANDONMENTS_V1.store(0, Ordering::Release);
}

#[cfg(test)]
pub(crate) fn topology_reservation_abandonments_v1() -> u64 {
    TOPOLOGY_RESERVATION_ABANDONMENTS_V1.load(Ordering::Acquire)
}
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod association_epoch_loom;
mod association_socket_ops;
mod association_state;
mod error;
mod platform;
mod prepared_terminal;
pub(in crate::net) use platform::observe_wake_wait;
pub(crate) use platform::wait_until_wake;
pub(in crate::net) use platform::wait_until_wake_deadline;
pub(in crate::net) mod realization;
pub(crate) mod realtime_send;
mod realtime_timing;
pub(crate) use realtime_timing::{DescriptorAcquisitionEvidenceV1, IcmpTimingCaptureV1};
pub(crate) mod packet_accounting;
mod receive;
mod receive_observation;
mod retirement_core;
mod send_completion;
#[cfg(all(test, not(miri)))]
pub(crate) mod test_support;
mod types;
mod wake;
mod worker_io_owner;
pub(crate) use error::{AssociationStale, ManagedSendFailureV1, ManagedSocketError};
pub(crate) use receive::ReceiveBuffer;
#[cfg(test)]
pub(crate) use receive::ReceivedPacket;
#[cfg(all(test, not(loom)))]
pub(crate) use receive::initialized_receive_buffer_for_owner_test;
pub(crate) use wake::ManagedWakePair;
pub(crate) use worker_io_owner::{PreparedWorkerSocketIoOwnerV1, WorkerSocketIoOwnerV1};

#[cfg(test)]
pub(crate) use types::ModeledManagedSendBackendV1;
pub(crate) use types::{
    AssociationOperation, AssociationState, ClearTransitionPhase, DisconnectOutcome,
    ManagedSendPath, ManagedSendResult,
};
use types::{
    IoLeaseAcquireError, PublishedAssociation, PublishedAssociationMode, next_association_epoch,
    peer_absent_error, peer_network_address_matches,
};

enum TransitionBackendV1 {
    System,
    #[cfg(all(test, not(miri)))]
    Test(TestTransitionBackendV1),
}

#[cfg(all(test, not(miri)))]
enum TestTransitionBackendV1 {
    Fake(Arc<test_support::FakeBackend>),
    ParallelSend(Arc<concurrency_tests::ParallelSendBackend>),
    BlockingFallback(Arc<concurrency_tests::BlockingFallbackBackend>),
    BlockingTransition(Arc<concurrency_tests::BlockingTransitionBackend>),
}

#[cfg(all(test, not(miri)))]
macro_rules! finite_test_backend_from {
    ($backend:ty, $variant:ident) => {
        impl From<Arc<$backend>> for TestTransitionBackendV1 {
            fn from(backend: Arc<$backend>) -> Self {
                Self::$variant(backend)
            }
        }
    };
}

#[cfg(all(test, not(miri)))]
finite_test_backend_from!(test_support::FakeBackend, Fake);
#[cfg(all(test, not(miri)))]
finite_test_backend_from!(concurrency_tests::ParallelSendBackend, ParallelSend);
#[cfg(all(test, not(miri)))]
finite_test_backend_from!(concurrency_tests::BlockingFallbackBackend, BlockingFallback);
#[cfg(all(test, not(miri)))]
finite_test_backend_from!(
    concurrency_tests::BlockingTransitionBackend,
    BlockingTransition
);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
struct AssociationStateV1 {
    association: AssociationState,
    required_local_bind: SocketAddr,
}

impl AssociationStateV1 {
    const fn new(association: AssociationState, required_local_bind: SocketAddr) -> Self {
        Self {
            association,
            required_local_bind,
        }
    }

    const fn snapshot(&self) -> (AssociationState, SocketAddr) {
        (self.association, self.required_local_bind)
    }
}

#[doc = "pkthere-semantic-classification|socket-inner-owner"]
struct ManagedSocketInnerV1 {
    /// Exact plan-owned identity used before manager publication completes.
    /// It is supplied by topology construction rather than a shared allocator.
    construction_authority_identity: SocketAuthorityIdentity,
    descriptor: ManagedSocketDescriptorV1,
    realization_evidence: Option<realization::SocketEvidenceId>,
    resolved_policy: Option<pkthere_socket_policy::v1::ResolvedSocketPolicy>,
    association_state: association_state::ProductionAssociationStateCoreV1,
    published_association: AuthorityAtomic<SocketTopology, AtomicU64>,
    io_gate: AuthorityAtomic<SocketTopology, AtomicU64>,
    worker_io_lanes: AuthorityOnceLock<SocketTopology, Box<[SocketIoLaneSlot]>>,
    control_io_lane: SocketIoLaneSlot,
    authority_identity: AuthorityOnceLock<SocketTopology, SocketAuthorityIdentity>,
    authority_phase: AuthorityAtomic<SocketTopology, AtomicU8>,
    peer_verification: PeerVerification,
    backend: TransitionBackendV1,
}

/// Physical descriptor storage governed by the association gate.
///
/// Readers borrow the socket only while owning an I/O lane or the closed
/// topology reservation. The topology owner takes it only after closing
/// admission and draining every lane.
// SAFETY: shared reads are protected by generational I/O lanes; the sole
// mutation is performed by the closed, fully drained topology owner. The
// descriptor cannot be taken until every lane capable of holding a borrow has
// acknowledged the closing generation.
#[doc = "pkthere-semantic-classification|socket-descriptor-projection"]
struct ManagedSocketDescriptorV1 {
    socket: DrainedResourceCellV1<Socket>,
}

// SAFETY: reads are admitted only while the resource gate is open; the sole
// take occurs after that gate has closed and every admitted reader drained.
struct DrainedResourceCellV1<T>(std::cell::UnsafeCell<Option<T>>);

impl<T> ReviewedSynchronizationOwnerV1 for DrainedResourceCellV1<T> {}

// SAFETY: the enclosing gate protocol excludes mutation while a shared borrow
// exists. Moving the stored resource between threads is sound when `T: Send`.
unsafe impl<T: Send> Sync for DrainedResourceCellV1<T> {}

impl<T> DrainedResourceCellV1<T> {
    const fn new(value: T) -> Self {
        Self(std::cell::UnsafeCell::new(Some(value)))
    }

    fn borrow_after_admission<'resource>(
        &'resource self,
        authorization: &impl DescriptorBorrowAuthorizationV1,
    ) -> Option<&'resource T> {
        authorization.validate_descriptor_borrow();
        // SAFETY: the caller owns an admitted reader lane or the exclusive
        // drained topology token, so the value cannot be taken concurrently.
        unsafe { (&*self.0.get()).as_ref() }
    }

    fn take_after_drain(&self) -> Option<T> {
        // SAFETY: admission is closed and every reader lane has drained.
        unsafe { (&mut *self.0.get()).take() }
    }
}

#[cfg(all(test, miri))]
mod descriptor_miri_tests {
    use super::{DrainedResourceCellV1, UnpublishedDescriptorAccessV1};

    #[test]
    #[doc = "pkthere-miri|Drained descriptor UnsafeCell ownership and teardown"]
    fn drained_resource_cell_borrows_then_transfers_exactly_once() {
        let cell = DrainedResourceCellV1::new(Box::new(41_u64));
        let access = UnpublishedDescriptorAccessV1(());
        assert_eq!(
            cell.borrow_after_admission(&access).map(|value| **value),
            Some(41)
        );
        let resource = cell.take_after_drain().expect("take drained resource");
        assert_eq!(*resource, 41);
        assert!(cell.borrow_after_admission(&access).is_none());
        assert!(cell.take_after_drain().is_none());
    }
}

// SAFETY: the `ManagedSocketDescriptorV1` contract above makes concurrent
// mutation impossible while any admitted descriptor borrow exists.
unsafe impl Sync for ManagedSocketDescriptorV1 {}

trait DescriptorBorrowAuthorizationV1 {
    fn validate_descriptor_borrow(&self) {}
}

struct UnpublishedDescriptorAccessV1(());

impl DescriptorBorrowAuthorizationV1 for UnpublishedDescriptorAccessV1 {}
impl DescriptorBorrowAuthorizationV1 for worker_io_owner::WorkerSocketIoBorrowV1<'_> {}
impl DescriptorBorrowAuthorizationV1 for topology_permits::TopologyDescriptorAccessV1 {}
impl DescriptorBorrowAuthorizationV1 for TopologyReservationV1 {}
impl DescriptorBorrowAuthorizationV1 for ActiveIoGuard<'_> {}

impl ManagedSocketDescriptorV1 {
    const fn new(socket: Socket) -> Self {
        Self {
            socket: DrainedResourceCellV1::new(socket),
        }
    }

    fn borrow<'permit>(
        &'permit self,
        authorization: &'permit impl DescriptorBorrowAuthorizationV1,
    ) -> Option<&'permit Socket> {
        // The sealed authorization proves an admitted worker/control lane or
        // exclusive drained-topology ownership.
        self.socket.borrow_after_admission(authorization)
    }

    fn take_after_drain(
        &self,
        access: topology_permits::TopologyDescriptorAccessV1,
    ) -> Option<Socket> {
        // Admission is closed and every I/O lane was observed idle.
        access.consume();
        self.socket.take_after_drain()
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(in crate::net) struct SocketAuthorityIdentity {
    flow: u64,
    direction: u8,
    generation: u64,
}

impl SocketAuthorityIdentity {
    pub(in crate::net) const fn for_role(
        role: SocketRole,
        socket_slot: u32,
        generation: u64,
    ) -> Self {
        Self {
            flow: socket_slot as u64 + 1,
            direction: match role {
                SocketRole::Listener => 0,
                SocketRole::Upstream => 1,
            },
            generation,
        }
    }
}

impl ManagedSocketInnerV1 {
    #[inline]
    fn io_lane(&self, lane: SocketIoLane) -> Option<&SocketIoLaneSlot> {
        match lane {
            SocketIoLane::Worker(index) => self.worker_io_lanes.get()?.get(index),
            SocketIoLane::Control => Some(&self.control_io_lane),
        }
    }

    fn active_io_count(&self) -> usize {
        let worker_count = self.worker_io_lanes.get().map_or(0, |lanes| {
            lanes
                .iter()
                .filter(|lane| epoch_lane_is_active(lane.active_epoch.load(Ordering::Acquire)))
                .count()
        });
        worker_count
            + usize::from(epoch_lane_is_active(
                self.control_io_lane.active_epoch.load(Ordering::Acquire),
            ))
    }

    fn acknowledge_idle_io_lanes<Owner: EpochGateOwnerV1>(
        &self,
        transition: &ClosingEpochGateV1<Owner>,
    ) -> Result<bool, ()> {
        let mut all_acknowledged = true;
        if let Some(lanes) = self.worker_io_lanes.get() {
            for lane in lanes {
                all_acknowledged &=
                    acknowledge_epoch_lane_for_writer(&lane.active_epoch, transition)
                        .map_err(|_| ())?;
            }
        }
        all_acknowledged &=
            acknowledge_epoch_lane_for_writer(&self.control_io_lane.active_epoch, transition)
                .map_err(|_| ())?;
        Ok(all_acknowledged)
    }

    fn io_lanes_ready_for_close(&self, epoch: u64) -> Result<bool, ()> {
        let mut ready = true;
        if let Some(lanes) = self.worker_io_lanes.get() {
            for lane in lanes {
                ready &=
                    epoch_lane_ready_for_close(lane.active_epoch.load(Ordering::Acquire), epoch)
                        .map_err(|_| ())?;
            }
        }
        ready &= epoch_lane_ready_for_close(
            self.control_io_lane.active_epoch.load(Ordering::Acquire),
            epoch,
        )
        .map_err(|_| ())?;
        Ok(ready)
    }
}

#[must_use]
#[doc = "pkthere-semantic-classification|topology-authority-lease"]
pub(crate) struct TopologyAuthorityLeaseV1<'socket> {
    published: PublishedAssociation,
    lane: SocketIoLane,
    _kind: IoKind,
    _authority: Option<ManuallyDrop<AuthorityScope<SocketIo>>>,
    _active_io: Option<ManuallyDrop<ActiveIoGuard<'socket>>>,
}

#[must_use]
#[doc = "pkthere-semantic-classification|active-io-borrow"]
struct ActiveIoGuard<'socket> {
    inner: &'socket ManagedSocketInnerV1,
    permit: Option<ManuallyDrop<SocketEpochLanePermit<'socket>>>,
}

impl<'socket> ActiveIoGuard<'socket> {
    #[inline]
    fn inner(&self) -> &ManagedSocketInnerV1 {
        self.inner
    }

    fn release(mut self) {
        let permit = self.permit.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("active socket I/O guard lost its epoch permit")
        });
        if ManuallyDrop::into_inner(permit).release().is_err() {
            publish_process_fatal_static("active socket I/O terminal release lost its epoch lane");
        }
    }

    fn into_readiness_pin(mut self) -> ReadinessPollPinV1<'socket> {
        ReadinessPollPinV1 {
            permit: self.permit.take(),
        }
    }
}

/// Pins only the kernel poll registration, not socket I/O authority. A
/// topology writer must observe this lane drained before closing the fd.
#[must_use = "the readiness poll pin must release after the kernel wait"]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
struct ReadinessPollPinV1<'socket> {
    permit: Option<ManuallyDrop<SocketEpochLanePermit<'socket>>>,
}

impl ReadinessPollPinV1<'_> {
    fn release(mut self) {
        let permit = self.permit.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("readiness poll pin lost its epoch permit")
        });
        if ManuallyDrop::into_inner(permit).release().is_err() {
            publish_process_fatal_static("readiness poll pin lost its epoch lane");
        }
    }
}

impl Drop for ReadinessPollPinV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-managed-socket-readinesspollpin-drop|drop"]
    fn drop(&mut self) {
        if self.permit.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(epoch_lane_emergency_failure_code(6));
        }
    }
}

#[repr(align(128))]
struct SocketIoLaneSlot {
    active_epoch: AuthorityAtomic<SocketIo, AtomicU64>,
    publication_owned: WorkerSocketOwnershipClaimV1<AuthorityAtomic<SocketDescriptor, AtomicBool>>,
    #[cfg(any(test, feature = "authority-audit"))]
    descriptor_publications: AuthorityAtomic<DiagnosticCounter, AtomicU64>,
}

impl ReviewedSynchronizationOwnerV1 for SocketIoLaneSlot {}

impl SocketIoLaneSlot {
    const fn new() -> Self {
        Self {
            active_epoch: AuthorityAtomic::new_u64(0, SocketGateAssociation),
            publication_owned: WorkerSocketOwnershipClaimV1::new(AuthorityAtomic::new_bool(
                false,
                WorkerSocketIoOwnership,
            )),
            #[cfg(any(test, feature = "authority-audit"))]
            descriptor_publications: AuthorityAtomic::new_u64(0, DiagnosticCounterProtocol),
        }
    }

    #[cfg(all(test, not(miri)))]
    fn descriptor_reload_count(&self) -> u64 {
        self.descriptor_publications.load(Ordering::Relaxed)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SocketIoLane {
    Worker(usize),
    Control,
}

#[must_use]
pub(crate) struct ManagedReadinessV1<'socket> {
    lease: TopologyAuthorityLeaseV1<'socket>,
    packet_ready: bool,
    wake_ready: bool,
}

/// Advisory readiness after releasing the poll's I/O lease. The exact
/// physical owner stays borrowed, but no gate is held while flow admission
/// is attempted. Revalidation cannot switch descriptors or epochs.
#[must_use]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct ManagedReadinessObservationV1<'socket> {
    socket: &'socket ManagedSocket,
    owner: &'socket mut WorkerSocketIoOwnerV1,
    epoch: u64,
    packet_ready: bool,
    wake_ready: bool,
}

/// Owns an exact logical owner borrow and epoch. The descriptor is reacquired
/// and pinned only while the kernel readiness wait is in progress.
#[must_use]
struct PreparedManagedReadinessPollV1<'socket> {
    socket: &'socket ManagedSocket,
    owner: &'socket mut WorkerSocketIoOwnerV1,
    epoch: u64,
}

#[must_use = "bound managed receive must execute its exact readiness and buffer authority"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundManagedReceiveSyscallV1<'socket, 'buffer, const CAPACITY: usize> {
    readiness: ManagedReadinessV1<'socket>,
    buffer: &'buffer mut ReceiveBuffer<CAPACITY>,
    syscall: ReceiveSyscall,
    oversize: pkthere_socket_policy::v1::ReceiveOversizePolicyV1,
}

/// Sealed evidence that one receive syscall returned a packet. Its timestamp
/// is captured in the same production operation and cannot be manufactured by
/// a caller completing a control-observation transaction.
#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct ManagedReceiveObservationV1 {
    packet: receive::ReceivedPacketMetadataV1,
    received_at: std::time::Instant,
    connected: bool,
    topology_epoch: u64,
}

#[must_use]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct ManagedControlReceiveEvidenceV1 {
    received_at: std::time::Instant,
}

/// The exact successful receive after its optional control-observation lane
/// has been bound. Packet storage and causal receive evidence remain in this
/// one owner until classification or terminal rejection consumes it.
#[must_use = "a bound managed receive must classify or reject its exact observation"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct ManagedBoundReceiveObservationV1<'flow> {
    packet: Option<ManuallyDrop<receive::ReceivedPacketMetadataV1>>,
    received_at: std::time::Instant,
    connected: bool,
    topology_epoch: u64,
    control: Option<ManuallyDrop<ReceivedControlObservationV1<'flow>>>,
}

/// Classified form of the same receive. The packet borrow and the exact
/// control guard stay paired until the worker has copied the admitted packet
/// into its preallocated physical owner.
#[must_use = "a classified managed receive must transfer its exact control observation"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct ManagedClassifiedReceiveObservationV1<'flow> {
    packet: Option<ManuallyDrop<receive::ReceivedPacketMetadataV1>>,
    control: Option<ManuallyDrop<ControlObservationGuardV1<'flow>>>,
    classification_error: Option<std::io::Error>,
}

fn publish_bound_receive_abandonment_v1() {
    #[cfg(not(test))]
    latch_emergency_failure_code(deferred_observation_emergency_failure_code(6));
}

fn publish_classified_receive_abandonment_v1() {
    #[cfg(not(test))]
    latch_emergency_failure_code(deferred_observation_emergency_failure_code(7));
}

impl Drop for ManagedBoundReceiveObservationV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-managed-socket-managedboundreceiveobservation-drop|drop"]
    fn drop(&mut self) {
        if self.packet.is_some() || self.control.is_some() {
            publish_bound_receive_abandonment_v1();
        }
    }
}

impl Drop for ManagedClassifiedReceiveObservationV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-managed-socket-managedclassifiedreceiveobservation-drop|drop"]
    fn drop(&mut self) {
        if self.packet.is_some() || self.control.is_some() || self.classification_error.is_some() {
            publish_classified_receive_abandonment_v1();
        }
    }
}

#[must_use]
pub(crate) struct ManagedSendLeaseV1<'socket> {
    authority: TopologyAuthorityLeaseV1<'socket>,
}

/// One exact socket-I/O lease bound to a single backend operation.
#[must_use = "a prepared managed backend send must execute exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct PreparedManagedBackendSendV1<'socket, 'buffers, 'wire> {
    lease: ManuallyDrop<Option<ManagedSendLeaseV1<'socket>>>,
    buffers: &'buffers [IoSlice<'wire>],
    destination: &'buffers SockAddr,
}

impl Drop for PreparedManagedBackendSendV1<'_, '_, '_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-managed-socket-preparedmanagedbackendsend-drop|drop"]
    fn drop(&mut self) {
        if self.lease.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(epoch_lane_emergency_failure_code(15));
        }
    }
}

/// Opaque completion of one managed-socket packet backend attempt.  Only the
/// socket/payload implementation can mint it, so worker callers cannot supply
/// a fabricated `Result` or timestamps to packet finality.
#[must_use = "managed backend completion must terminalize its bound packet attempt"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct ManagedPacketBackendCompletionV1 {
    result: Result<ManagedSendResult, ManagedSendFailureV1>,
    attempted_at: std::time::Instant,
    completed_at: std::time::Instant,
}

impl PreparedManagedBackendSendV1<'_, '_, '_> {
    pub(crate) fn execute(mut self) -> ManagedPacketBackendCompletionV1 {
        let lease = self.lease.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "prepared managed backend send lost its exact socket lease",
            )
        });
        let attempted_at = std::time::Instant::now();
        let result = lease.send_packet(self.buffers, self.destination);
        lease.release();
        ManagedPacketBackendCompletionV1 {
            result,
            attempted_at,
            completed_at: std::time::Instant::now(),
        }
    }
}

impl StableSocketTerminalV1 for ManagedSendLeaseV1<'_> {
    fn finish(self) {
        self.release();
    }
}

impl ManagedReadinessV1<'_> {
    #[inline]
    pub(crate) const fn flags(&self) -> (bool, bool) {
        (self.packet_ready, self.wake_ready)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IoKind {
    Receive,
    Send,
}

impl TopologyAuthorityLeaseV1<'_> {
    fn active_io(&self) -> &ActiveIoGuard<'_> {
        self._active_io.as_deref().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("socket topology lease lost active I/O authority")
        })
    }

    fn release(mut self) {
        let authority = self._authority.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("socket topology lease lost audit authority")
        });
        ManuallyDrop::into_inner(authority).terminal_release();
        let active = self._active_io.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("socket topology lease lost active I/O permit")
        });
        ManuallyDrop::into_inner(active).release();
    }

    #[inline]
    fn descriptor(&self) -> &Socket {
        self.active_io()
            .inner
            .descriptor
            .borrow(self.active_io())
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "active socket I/O permit lost its physical descriptor",
                )
            })
    }

    #[inline]
    fn connected(&self) -> bool {
        matches!(self.published.mode(), PublishedAssociationMode::Connected)
    }

    #[inline]
    pub(crate) const fn epoch(&self) -> u64 {
        self.published.epoch()
    }
}

impl<'socket> TopologyAuthorityLeaseV1<'socket> {
    fn into_readiness_pin(mut self) -> ReadinessPollPinV1<'socket> {
        let authority = self._authority.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("readiness lease lost audit authority")
        });
        ManuallyDrop::into_inner(authority).terminal_release();
        let active = self._active_io.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("readiness lease lost epoch permit")
        });
        ManuallyDrop::into_inner(active).into_readiness_pin()
    }
}

impl<'socket> TopologyAuthorityLeaseV1<'socket> {
    fn retained_inner(&self) -> &'socket ManagedSocketInnerV1 {
        self._active_io
            .as_ref()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "socket topology lease lost retained active-I/O authority",
                )
            })
            .inner
    }
}

impl Drop for ActiveIoGuard<'_> {
    #[inline]
    #[doc = "pkthere-allocation-owner|allocation-drop-net-managed-socket-activeioguard-drop|drop"]
    fn drop(&mut self) {
        if self.permit.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(epoch_lane_emergency_failure_code(6));
        }
    }
}

impl Drop for TopologyAuthorityLeaseV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-managed-socket-topologyauthoritylease-drop|drop"]
    fn drop(&mut self) {
        if self._authority.is_some() || self._active_io.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(epoch_lane_emergency_failure_code(7));
        }
    }
}

/// Shared logical authority for one descriptor and its kernel association.
///
/// Clones retain only a weak descriptor reference. The detachable owner slot
/// is the sole persistent strong descriptor owner, so retiring the slot closes
/// the kernel descriptor even while stale logical handles remain alive.
#[must_use]
#[doc = "pkthere-semantic-classification|socket-owner"]
pub(crate) struct ManagedSocket {
    inner: std::mem::ManuallyDrop<Arc<ManagedSocketInnerV1>>,
    armed: bool,
}

impl Clone for ManagedSocket {
    fn clone(&self) -> Self {
        let operation = AuditedOperationScope::enter(RefcountClone).unwrap_or_else(|_| {
            fatal_invariant_or_shutdown_static(
                "managed-socket shared-owner clone violated authority policy",
            )
        });
        let inner = std::mem::ManuallyDrop::new(Arc::clone(&self.inner));
        operation.terminal_release();
        Self { inner, armed: true }
    }
}

impl ManagedSocket {
    /// Consumes one logical socket owner and performs its sole permitted
    /// refcount decrement under the refcount-finalization authority.
    pub(crate) fn terminal_release(mut self) {
        let operation = AuditedOperationScope::enter(RefcountFinalize).unwrap_or_else(|_| {
            fatal_invariant_or_shutdown_static(
                "managed-socket terminal refcount finalization violated authority policy",
            )
        });
        // SAFETY: `armed` proves this consuming terminal owns the one still
        // initialized `ManuallyDrop<Arc<_>>`. Drop observes `armed = false`
        // and consequently cannot perform or repeat finalization.
        let inner = unsafe { ManuallyDrop::take(&mut self.inner) };
        self.armed = false;
        drop(inner);
        operation.terminal_release();
    }
}

impl Drop for ManagedSocket {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-managed-socket-managedsocket-drop|drop"]
    fn drop(&mut self) {
        // Abandonment is evidence-only. In particular, Drop never decrements
        // the Arc and can therefore never close a descriptor, allocate,
        // format, lock, invoke callbacks, or run the inner destructor graph.
        // Normal finalization is available only through `terminal_release`.
        if self.armed {
            #[cfg(not(test))]
            latch_emergency_failure_code(refcount_emergency_failure_code(1));
        }
    }
}

/// Unique worker-owned receive capability for one managed descriptor.
///
/// This type is intentionally not `Clone`. Senders may share `ManagedSocket`,
/// while production receive ownership remains with exactly one worker loop.
#[must_use]
pub(crate) struct ManagedReceiver {
    socket: ManuallyDrop<ManagedSocket>,
    armed: bool,
}

/// Exclusive topology reservation used while preparing a replacement.
///
/// The reservation closes I/O admission and drains existing bounded syscalls,
/// but does not retire the descriptor until the replacement is ready. Dropping
/// an uncommitted reservation reopens the original association at a new epoch,
/// so stale authorities cannot become valid again through rollback.
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
#[derive(Debug)]
struct TopologyReservationStateCoreV1 {
    phase: ClearTransitionPhase,
    completed: bool,
    socket_armed: bool,
    authority: Option<ManuallyDrop<AuthorityScope<SocketTopology>>>,
}

#[derive(Debug)]
#[must_use = "topology reservation ownership must be applied or released"]
pub(crate) struct TopologyReservationV1 {
    socket: ManuallyDrop<ManagedSocket>,
    gate_permit: Option<ManuallyDrop<ClosedEpochGateV1<ManagedSocket>>>,
    previous: AssociationState,
    previous_local_bind: SocketAddr,
    epoch: u64,
    operation: AssociationOperation,
    staged: Option<AssociationState>,
    staged_local_bind: Option<SocketAddr>,
    state: TopologyReservationStateCoreV1,
}

impl EpochGateOwnerV1 for ManagedSocket {
    type Gate = AuthorityAtomic<SocketTopology, std::sync::atomic::AtomicU64>;

    fn epoch_gate(&self) -> &Self::Gate {
        &self.inner.io_gate
    }

    fn terminal_release(self) {
        ManagedSocket::terminal_release(self);
    }
}

/// A topology reservation after one association syscall phase completed.
///
/// This owner exposes only observation and terminal publication. It cannot
/// issue another connect, disconnect, or reconnect operation, so successful
/// association mutation cannot be repeated by caller ordering.
#[derive(Debug)]
#[must_use]
pub(crate) struct AppliedTopologyReservationV1 {
    reservation: Option<TopologyReservationV1>,
}

/// Exclusive publication capability for a newly created replacement socket.
///
/// Unlike an ordinary topology reservation, this token cannot publish without
/// also making the replacement's authority identity visible. Keeping that
/// terminal choice in the type prevents grouped manager code from accidentally
/// committing a replacement through the ordinary association path.
#[derive(Debug)]
#[must_use]
pub(crate) struct ReplacementPublicationReservationV1 {
    reservation: Option<TopologyReservationV1>,
}

pub(in crate::net) use topology_permits::ParkedReplacementPublicationReservationV1;

/// Irreversible topology ownership after the persistent descriptor was taken
/// and retired for replacement.
///
/// This typestate intentionally exposes no rollback operation. The only
/// completion is publication of the retired old topology; replacement
/// publication is owned separately by the new descriptor reservation.
pub(crate) use retirement_core::{DescriptorRetirementV1, ReplacementBoundTopologyReservationV1};

pub(in crate::net) fn park_topology_reservation_batch<Reservation>(
    reservations: &mut [Option<Reservation>],
) -> Result<(), ManagedSocketError>
where
    Reservation: topology_permits::ParkableTopologyReservationV1,
{
    for slot in reservations.iter_mut().rev() {
        if let Some(reservation) = slot.take() {
            let parked = reservation.park_topology_authority()?;
            *slot = Some(Reservation::restore_parked(parked));
        }
    }
    Ok(())
}

pub(in crate::net) fn park_replacement_publication_pairs(
    listeners: &mut [Option<ReplacementPublicationReservationV1>],
    upstreams: &mut [Option<ReplacementPublicationReservationV1>],
) -> Result<(), ManagedSocketError> {
    for (listener, upstream) in listeners.iter_mut().zip(upstreams).rev() {
        if let Some(reservation) = upstream.take() {
            *upstream = Some(reservation.park_authority()?.0);
        }
        if let Some(reservation) = listener.take() {
            *listener = Some(reservation.park_authority()?.0);
        }
    }
    Ok(())
}

impl ManagedReceiver {
    pub(crate) fn new(socket: &ManagedSocket) -> Self {
        Self {
            socket: ManuallyDrop::new(socket.clone()),
            armed: true,
        }
    }

    pub(crate) fn topology_epoch(&self) -> u64 {
        self.socket.topology_epoch()
    }

    #[cfg(all(test, not(miri)))]
    pub(crate) fn same_descriptor_for_test(&self, socket: &ManagedSocket) -> bool {
        self.socket.same_descriptor(socket)
    }

    pub(crate) fn prepare_worker_socket_io_owner(
        &self,
        worker_id: usize,
    ) -> io::Result<WorkerSocketIoOwnerV1> {
        PreparedWorkerSocketIoOwnerV1::prepare(&self.socket, worker_id)
            .map(PreparedWorkerSocketIoOwnerV1::activate)
    }

    pub(crate) fn terminal_release(mut self) {
        // SAFETY: `armed` is cleared before Drop can observe this owner; this
        // consuming method is the sole normal path that extracts the socket.
        let socket = unsafe { ManuallyDrop::take(&mut self.socket) };
        self.armed = false;
        socket.terminal_release();
    }

    pub(crate) fn wait_until_readable_or_wake<'socket>(
        &'socket self,
        io_owner: &'socket mut WorkerSocketIoOwnerV1,
        wake: &std::net::UdpSocket,
        timeout: Duration,
    ) -> io::Result<ManagedReadinessObservationV1<'socket>> {
        self.socket
            .wait_until_readable_or_wake(io_owner, wake, timeout)
    }

    pub(in crate::net) fn wait_until_readable_or_wake_deadline<'socket>(
        &'socket self,
        io_owner: &'socket mut WorkerSocketIoOwnerV1,
        wake: &std::net::UdpSocket,
        deadline: Instant,
    ) -> io::Result<ManagedReadinessObservationV1<'socket>> {
        self.socket
            .wait_until_readable_or_wake_deadline(io_owner, wake, deadline)
    }
}

impl Drop for ManagedReceiver {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-managed-socket-managedreceiver-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            #[cfg(not(test))]
            latch_emergency_failure_code(refcount_emergency_failure_code(2));
        }
    }
}

impl fmt::Debug for ManagedSocket {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ManagedSocket")
            .field("association", &self.association())
            .finish_non_exhaustive()
    }
}

mod api;
pub(in crate::net) use api::{
    PreparedManagedListenerSocketV1, PreparedManagedUpstreamSocketV1,
    PreparedUpstreamRealizationPartsV1, PreparedWorkerManagedListenerSocketV1,
};
mod topology_batch;
mod topology_permits;
mod transition_backend;

pub(in crate::net) use topology_batch::AcquiredTopologyReservationBatchV1;

#[cfg(all(test, not(miri)))]
mod tests;

#[cfg(all(test, not(miri)))]
mod worker_io_owner_tests;

#[cfg(all(test, not(miri)))]
mod concurrency_tests;
