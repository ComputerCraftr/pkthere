#![cfg(all(test, not(miri)))]

use super::{
    AssociationOperation, IoSlice, ManagedSendResult, ManagedSocket, ManagedSocketError,
    ManagedWakePair, PeerVerification, ReceiveBuffer, ReceiveSyscall, ReceivedPacket, SockAddr,
    Socket, SocketAddr, SocketIoLane, io,
};
use crate::atomic_core::epoch_lane_is_active;
use crate::flow_state::FlowRuntimeStateV1;
use crate::net::managed_socket::DEST_ADDR_REQUIRED;
use crate::net::managed_socket::IoKind::Receive;
use crate::net::managed_socket::ManagedSendFailureV1;
use crate::net::managed_socket::PreparedWorkerSocketIoOwnerV1;
use crate::net::managed_socket::PublishedAssociationMode::Poisoned;
use crate::net::managed_socket::PublishedAssociationMode::Transitioning;
#[cfg(all(loom, not(windows)))]
use crate::net::managed_socket::{
    PreparedManagedListenerSocketV1, PreparedWorkerManagedListenerSocketV1,
};
use crate::test_timing::MANAGED_SOCKET_READINESS_WAIT;
use socket2::{Domain, Protocol, Type};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[cfg(all(loom, not(windows)))]
pub(in crate::net) fn modeled_worker_prepared_listener_v1()
-> (super::PreparedWorkerManagedListenerSocketV1, ManagedSocket) {
    let socket = fake_socket(Arc::new(FakeBackend::default()));
    let retained = socket.clone();
    let prepared = PreparedManagedListenerSocketV1::armed_for_allocation_test(
        socket,
        pkthere_socket_policy::v1::socket_post_bind_policy(
            pkthere_socket_policy::v1::SocketCreationPath::Datagram,
        ),
    );
    (
        PreparedWorkerManagedListenerSocketV1::armed_for_allocation_test(prepared),
        retained,
    )
}

#[cfg(all(loom, not(windows)))]
pub(in crate::net) fn modeled_owner_count_v1(socket: &ManagedSocket) -> usize {
    Arc::strong_count(&socket.inner)
}

pub(crate) fn receive_observed<const CAPACITY: usize>(
    readiness: super::ManagedReadinessV1<'_>,
    buffer: &mut ReceiveBuffer<CAPACITY>,
    syscall: ReceiveSyscall,
    oversize: pkthere_socket_policy::v1::ReceiveOversizePolicyV1,
) -> io::Result<Option<super::ManagedReceiveObservationV1>> {
    readiness.bind_receive(buffer, syscall, oversize).execute()
}

pub(crate) struct FakeState {
    pub(crate) realtime_preparation_delay: Duration,
    pub(crate) calls: Vec<&'static str>,
    pub(crate) peer: Option<SocketAddr>,
    pub(crate) fail_connect: bool,
    pub(crate) fail_disconnect: bool,
    pub(crate) panic_disconnect: bool,
    pub(crate) destination_required_on_send: bool,
    pub(crate) report_peer: bool,
    pub(crate) reported_peer_override: Option<SocketAddr>,
    pub(crate) local: SocketAddr,
    pub(crate) disconnect_local_after: Option<SocketAddr>,
    pub(crate) disconnect_mutates_on_error: bool,
    pub(crate) fail_peer_inspection_after_disconnect: bool,
}

impl Default for FakeState {
    fn default() -> Self {
        Self {
            realtime_preparation_delay: Duration::ZERO,
            calls: Vec::new(),
            peer: None,
            fail_connect: false,
            fail_disconnect: false,
            panic_disconnect: false,
            destination_required_on_send: false,
            report_peer: true,
            reported_peer_override: None,
            local: SocketAddr::from(([0, 0, 0, 0], 0)),
            disconnect_local_after: None,
            disconnect_mutates_on_error: false,
            fail_peer_inspection_after_disconnect: false,
        }
    }
}

#[derive(Default)]
pub(crate) struct FakeBackend {
    pub(crate) state: Mutex<FakeState>,
    pub(crate) flow_state: Option<Arc<FlowRuntimeStateV1>>,
}

impl FakeBackend {
    fn assert_flow_mutex_free(&self) {
        if self.flow_state.is_some() {
            assert!(
                !crate::authority::is_held_for_test(crate::authority::AuthorityId::FlowReservation),
                "socket backend syscall observed client-flow authority held"
            );
        }
    }
}

pub(super) fn assert_backend_socket_argument(socket: &Socket) {
    assert!(
        socket.local_addr().is_ok(),
        "backend received an invalid socket"
    );
}

pub(super) fn assert_backend_destination_argument(destination: &SockAddr) {
    assert!(
        destination.as_socket().is_some(),
        "backend received a non-INET destination"
    );
}

impl FakeBackend {
    pub(super) fn connect(&self, socket: &Socket, peer: &SockAddr) -> io::Result<()> {
        assert_backend_socket_argument(socket);
        self.assert_flow_mutex_free();
        let mut state = self.state.lock().expect("fake state");
        state.calls.push("connect");
        if state.fail_connect {
            return Err(io::Error::other("injected connect failure"));
        }
        state.peer = peer.as_socket();
        Ok(())
    }

    pub(super) fn perform_observed_disconnect(&self, socket: &Socket) -> io::Result<()> {
        assert_backend_socket_argument(socket);
        self.assert_flow_mutex_free();
        let mut state = self.state.lock().expect("fake state");
        state.calls.push("disconnect");
        if state.panic_disconnect {
            drop(state);
            panic!("injected disconnect panic");
        }
        if state.fail_disconnect {
            if state.disconnect_mutates_on_error {
                state.peer = None;
                if let Some(local) = state.disconnect_local_after {
                    state.local = local;
                }
            }
            return Err(io::Error::other("injected disconnect failure"));
        }
        state.peer = None;
        if let Some(local) = state.disconnect_local_after {
            state.local = local;
        }
        Ok(())
    }

    pub(super) fn peer_addr(&self, socket: &Socket) -> io::Result<Option<SocketAddr>> {
        assert_backend_socket_argument(socket);
        self.assert_flow_mutex_free();
        let state = self.state.lock().expect("fake state");
        if state.fail_peer_inspection_after_disconnect && state.calls.last() == Some(&"disconnect")
        {
            return Err(io::Error::other("injected peer inspection failure"));
        }
        Ok(state
            .report_peer
            .then(|| state.reported_peer_override.or(state.peer))
            .flatten())
    }

    pub(super) fn local_addr(&self, socket: &Socket) -> io::Result<SocketAddr> {
        assert_backend_socket_argument(socket);
        self.assert_flow_mutex_free();
        Ok(self.state.lock().expect("fake state").local)
    }

    pub(super) fn send_connected(
        &self,
        socket: &Socket,
        buffers: &[IoSlice<'_>],
    ) -> io::Result<usize> {
        assert_backend_socket_argument(socket);
        self.assert_flow_mutex_free();
        let mut state = self.state.lock().expect("fake state");
        state.calls.push("send");
        if state.destination_required_on_send {
            return Err(io::Error::from_raw_os_error(DEST_ADDR_REQUIRED));
        }
        Ok(buffers.iter().map(|buffer| buffer.len()).sum())
    }

    pub(super) fn send_unconnected(
        &self,
        socket: &Socket,
        buffers: &[IoSlice<'_>],
        destination: &SockAddr,
    ) -> io::Result<usize> {
        assert_backend_socket_argument(socket);
        assert_backend_destination_argument(destination);
        self.assert_flow_mutex_free();
        self.state.lock().expect("fake state").calls.push("send_to");
        Ok(buffers.iter().map(|buffer| buffer.len()).sum())
    }
}

pub(crate) fn fake_socket(backend: Arc<FakeBackend>) -> ManagedSocket {
    fake_socket_with_verification(backend, PeerVerification::RequirePeerAddr)
}

pub(crate) fn unconfigured_fake_socket(backend: Arc<FakeBackend>) -> ManagedSocket {
    let required_local_bind = backend.state.lock().expect("fake state").local;
    let socket =
        Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).expect("create test socket");
    ManagedSocket::with_backend_checked(
        socket,
        backend.into(),
        PeerVerification::RequirePeerAddr,
        None,
        required_local_bind,
    )
    .expect("fake socket starts unconnected")
}

pub(crate) fn fake_socket_with_verification(
    backend: Arc<FakeBackend>,
    peer_verification: PeerVerification,
) -> ManagedSocket {
    let required_local_bind = backend.state.lock().expect("fake state").local;
    let socket =
        Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).expect("create test socket");
    ManagedSocket::with_backend(
        socket,
        backend.into(),
        peer_verification,
        required_local_bind,
    )
}

pub(crate) trait ProductionIoTestExt {
    fn acquire_topology_authority(
        &self,
        expected_epoch: u64,
        lane: SocketIoLane,
    ) -> io::Result<super::TopologyAuthorityLeaseV1<'_>>;

    fn send_packet(
        &self,
        buffers: &[IoSlice<'_>],
        destination: &SockAddr,
    ) -> io::Result<ManagedSendResult>;

    fn receive<'a, const CAPACITY: usize>(
        &self,
        syscall: ReceiveSyscall,
        buffer: &'a mut ReceiveBuffer<CAPACITY>,
    ) -> io::Result<ReceivedPacket<'a>>;

    fn receive_in_lane<'a, const CAPACITY: usize>(
        &self,
        lane: SocketIoLane,
        syscall: ReceiveSyscall,
        buffer: &'a mut ReceiveBuffer<CAPACITY>,
    ) -> io::Result<ReceivedPacket<'a>>;

    fn disconnect_connected(&self) -> Result<(), ManagedSocketError>;

    fn reconnect_connected(&self, new_peer: SocketAddr) -> Result<(), ManagedSocketError>;

    fn retire(&self) -> Result<(), ManagedSocketError>;

    fn transition_lock_available_for_test(&self) -> bool;

    fn topology_transitioning_for_test(&self) -> bool;

    fn topology_poisoned_for_test(&self) -> bool;

    fn io_lane_active_for_test(&self, lane: SocketIoLane) -> bool;
}

impl ProductionIoTestExt for ManagedSocket {
    fn acquire_topology_authority(
        &self,
        expected_epoch: u64,
        lane: SocketIoLane,
    ) -> io::Result<super::TopologyAuthorityLeaseV1<'_>> {
        if lane != SocketIoLane::Control {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "worker topology test authority requires an explicit worker cache",
            ));
        }
        let lease = self.acquire_io_lease(Receive, lane, None)?;
        if lease.epoch() != expected_epoch {
            lease.release();
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "managed socket topology changed before test observation",
            ));
        }
        Ok(lease)
    }

    fn send_packet(
        &self,
        buffers: &[IoSlice<'_>],
        destination: &SockAddr,
    ) -> io::Result<ManagedSendResult> {
        let lease = self.acquire_control_send_lease()?;
        let result = lease
            .send_packet(buffers, destination)
            .map_err(ManagedSendFailureV1::into_test_io);
        lease.release();
        result
    }

    fn receive<'a, const CAPACITY: usize>(
        &self,
        syscall: ReceiveSyscall,
        buffer: &'a mut ReceiveBuffer<CAPACITY>,
    ) -> io::Result<ReceivedPacket<'a>> {
        self.receive_in_lane(SocketIoLane::Control, syscall, buffer)
    }

    fn receive_in_lane<'a, const CAPACITY: usize>(
        &self,
        lane: SocketIoLane,
        syscall: ReceiveSyscall,
        buffer: &'a mut ReceiveBuffer<CAPACITY>,
    ) -> io::Result<ReceivedPacket<'a>> {
        let oversize = pkthere_socket_policy::v1::ReceiveOversizePolicyV1 {
            mechanism: pkthere_socket_policy::v1::ReceiveOversizeMechanismV1::FullCaptureRequired,
            maximum_datagram_bytes: CAPACITY,
            required_capture_bytes: CAPACITY,
        };
        let wake = ManagedWakePair::new()?;
        let observed = match lane {
            SocketIoLane::Control => receive_observed(
                self.wait_until_readable_or_wake_control(
                    wake.receiver(),
                    MANAGED_SOCKET_READINESS_WAIT,
                )?,
                buffer,
                syscall,
                oversize,
            )?,
            SocketIoLane::Worker(worker_id) => {
                let mut cache = PreparedWorkerSocketIoOwnerV1::prepare(self, worker_id)?.activate();
                let observed = receive_observed(
                    self.wait_until_readable_or_wake(
                        &mut cache,
                        wake.receiver(),
                        MANAGED_SOCKET_READINESS_WAIT,
                    )?
                    .revalidate()?,
                    buffer,
                    syscall,
                    oversize,
                )?;
                cache.into_retired_control_plane()?;
                observed
            }
        };
        observed
            .ok_or_else(|| io::Error::new(io::ErrorKind::WouldBlock, "test packet was not ready"))?
            .into_packet_for_test(buffer)
    }

    fn disconnect_connected(&self) -> Result<(), ManagedSocketError> {
        self.reserve_topology(AssociationOperation::Disconnect)?
            .attempt_disconnect()?
            .commit()
    }

    fn reconnect_connected(&self, new_peer: SocketAddr) -> Result<(), ManagedSocketError> {
        self.reserve_topology(AssociationOperation::Reconnect)?
            .attempt_reconnect(new_peer)?
            .commit()
    }

    fn retire(&self) -> Result<(), ManagedSocketError> {
        if matches!(self.association(), super::AssociationState::Retired { .. }) {
            return Ok(());
        }
        self.reserve_topology(AssociationOperation::Replace)?
            .into_retired_for_replacement()?
            .publish_retired()
    }

    fn transition_lock_available_for_test(&self) -> bool {
        self.inner.association_state.is_available_for_test()
    }

    fn topology_transitioning_for_test(&self) -> bool {
        self.load_published_association().mode() == Transitioning
    }

    fn topology_poisoned_for_test(&self) -> bool {
        self.load_published_association().mode() == Poisoned
    }

    fn io_lane_active_for_test(&self, lane: SocketIoLane) -> bool {
        self.inner
            .io_lane(lane)
            .is_some_and(|slot| epoch_lane_is_active(slot.active_epoch.load(Ordering::Acquire)))
    }
}
