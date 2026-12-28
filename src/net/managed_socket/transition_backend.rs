#[cfg(all(test, not(miri)))]
use super::TestTransitionBackendV1;
use super::{TransitionBackendV1, peer_absent_error, platform};
use crate::authority::OperationId::SocketConnect;
use crate::authority::OperationId::SocketLocalInspection;
use crate::authority::OperationId::SocketPeerInspection;
use crate::authority::OperationId::SocketSend;
use crate::authority::{AuditedOperationScope, audited_operation};
use socket2::{MsgHdr, SockAddr, Socket};
use std::io::{self, IoSlice};
use std::marker::PhantomData;
use std::net::SocketAddr;
#[cfg(all(test, not(miri)))]
use std::{hint::spin_loop, time::Instant};

/// All avoidable backend setup precedes the final consuming slot gate. The
/// system arm contains the exact header passed to the platform syscall.
#[must_use = "prepared backend operation must send or cancel its audit scope"]
pub(super) struct PreparedRealtimeBackendSendV1<'backend, 'address, 'buffers> {
    prepared: RealtimeBackendOperationV1<'backend, 'address, 'buffers>,
}

enum RealtimeBackendOperationV1<'backend, 'address, 'buffers> {
    System {
        message: MsgHdr<'address, 'buffers, 'static>,
        operation: AuditedOperationScope,
        backend: PhantomData<&'backend ()>,
    },
    #[cfg(all(test, not(miri)))]
    Test {
        backend: &'backend TestTransitionBackendV1,
        buffers: &'buffers [IoSlice<'buffers>],
        destination: Option<&'address SockAddr>,
    },
}

impl PreparedRealtimeBackendSendV1<'_, '_, '_> {
    pub(super) fn send(self, socket: &Socket) -> io::Result<usize> {
        match self.prepared {
            RealtimeBackendOperationV1::System {
                message, operation, ..
            } => {
                let result = socket.sendmsg(&message, 0);
                operation.terminal_release();
                result
            }
            #[cfg(all(test, not(miri)))]
            RealtimeBackendOperationV1::Test {
                backend,
                buffers,
                destination,
            } => match destination {
                Some(destination) => backend.send_unconnected(socket, buffers, destination),
                None => backend.send_connected(socket, buffers),
            },
        }
    }

    pub(super) fn cancel(self) {
        match self.prepared {
            RealtimeBackendOperationV1::System { operation, .. } => operation.terminal_release(),
            #[cfg(all(test, not(miri)))]
            RealtimeBackendOperationV1::Test { .. } => {}
        }
    }
}
#[cfg(all(test, not(miri)))]
impl TestTransitionBackendV1 {
    pub(super) fn connect(&self, socket: &Socket, peer: &SockAddr) -> io::Result<()> {
        match self {
            Self::Fake(backend) => backend.connect(socket, peer),
            Self::ParallelSend(backend) => backend.connect(socket, peer),
            Self::BlockingFallback(backend) => backend.connect(socket, peer),
            Self::BlockingTransition(backend) => backend.connect(socket, peer),
        }
    }

    pub(super) fn perform_observed_disconnect(&self, socket: &Socket) -> io::Result<()> {
        match self {
            Self::Fake(backend) => backend.perform_observed_disconnect(socket),
            Self::ParallelSend(backend) => backend.perform_observed_disconnect(socket),
            Self::BlockingFallback(backend) => backend.perform_observed_disconnect(socket),
            Self::BlockingTransition(backend) => backend.perform_observed_disconnect(socket),
        }
    }

    pub(super) fn peer_addr(&self, socket: &Socket) -> io::Result<Option<SocketAddr>> {
        match self {
            Self::Fake(backend) => backend.peer_addr(socket),
            Self::ParallelSend(backend) => backend.peer_addr(socket),
            Self::BlockingFallback(backend) => backend.peer_addr(socket),
            Self::BlockingTransition(backend) => backend.peer_addr(socket),
        }
    }

    pub(super) fn local_addr(&self, socket: &Socket) -> io::Result<SocketAddr> {
        match self {
            Self::Fake(backend) => backend.local_addr(socket),
            Self::ParallelSend(backend) => backend.local_addr(socket),
            Self::BlockingFallback(backend) => backend.local_addr(socket),
            Self::BlockingTransition(backend) => backend.local_addr(socket),
        }
    }

    pub(super) fn send_connected(
        &self,
        socket: &Socket,
        buffers: &[IoSlice<'_>],
    ) -> io::Result<usize> {
        match self {
            Self::Fake(backend) => backend.send_connected(socket, buffers),
            Self::ParallelSend(backend) => backend.send_connected(socket, buffers),
            Self::BlockingFallback(backend) => backend.send_connected(socket, buffers),
            Self::BlockingTransition(backend) => backend.send_connected(socket, buffers),
        }
    }

    pub(super) fn send_unconnected(
        &self,
        socket: &Socket,
        buffers: &[IoSlice<'_>],
        destination: &SockAddr,
    ) -> io::Result<usize> {
        match self {
            Self::Fake(backend) => backend.send_unconnected(socket, buffers, destination),
            Self::ParallelSend(backend) => backend.send_unconnected(socket, buffers, destination),
            Self::BlockingFallback(backend) => {
                backend.send_unconnected(socket, buffers, destination)
            }
            Self::BlockingTransition(backend) => {
                backend.send_unconnected(socket, buffers, destination)
            }
        }
    }
}

impl TransitionBackendV1 {
    pub(super) fn prepare_realtime<'backend, 'address, 'buffers>(
        &'backend self,
        buffers: &'buffers [IoSlice<'buffers>],
        destination: Option<&'address SockAddr>,
    ) -> PreparedRealtimeBackendSendV1<'backend, 'address, 'buffers> {
        #[cfg(all(test, not(miri)))]
        if let Self::Test(backend) = self {
            if let TestTransitionBackendV1::Fake(fake) = backend {
                let delay = fake
                    .state
                    .lock()
                    .expect("fake preparation state")
                    .realtime_preparation_delay;
                if !delay.is_zero() {
                    // Fault injection models excessive bounded preparation
                    // CPU work, not a permitted wait with serving authority.
                    let until = Instant::now() + delay;
                    while Instant::now() < until {
                        spin_loop();
                    }
                }
            }
            return PreparedRealtimeBackendSendV1 {
                prepared: RealtimeBackendOperationV1::Test {
                    backend,
                    buffers,
                    destination,
                },
            };
        }
        let operation = audited_operation(SocketSend);
        let message = MsgHdr::new().with_buffers(buffers);
        let message = match destination {
            Some(destination) => message.with_addr(destination),
            None => message,
        };
        PreparedRealtimeBackendSendV1 {
            prepared: RealtimeBackendOperationV1::System {
                message,
                operation,
                backend: PhantomData,
            },
        }
    }

    pub(super) fn connect(&self, socket: &Socket, peer: &SockAddr) -> io::Result<()> {
        #[cfg(all(test, not(miri)))]
        if let Self::Test(backend) = self {
            return backend.connect(socket, peer);
        }
        let operation = audited_operation(SocketConnect);
        let result = socket.connect(peer);
        operation.terminal_release();
        result
    }

    pub(super) fn perform_observed_disconnect(&self, socket: &Socket) -> io::Result<()> {
        #[cfg(all(test, not(miri)))]
        if let Self::Test(backend) = self {
            return backend.perform_observed_disconnect(socket);
        }
        platform::disconnect(socket)
    }

    pub(super) fn peer_addr(&self, socket: &Socket) -> io::Result<Option<SocketAddr>> {
        #[cfg(all(test, not(miri)))]
        if let Self::Test(backend) = self {
            return backend.peer_addr(socket);
        }
        let operation = audited_operation(SocketPeerInspection);
        let result = match socket.peer_addr() {
            Ok(peer) => Ok(peer.as_socket()),
            Err(error) if peer_absent_error(&error) => Ok(None),
            Err(error) => Err(error),
        };
        operation.terminal_release();
        result
    }

    pub(super) fn local_addr(&self, socket: &Socket) -> io::Result<SocketAddr> {
        #[cfg(all(test, not(miri)))]
        if let Self::Test(backend) = self {
            return backend.local_addr(socket);
        }
        let operation = audited_operation(SocketLocalInspection);
        let result = match socket.local_addr() {
            Ok(address) => address
                .as_socket()
                .ok_or_else(|| io::Error::other("managed socket has a non-INET local address")),
            Err(error) => Err(error),
        };
        operation.terminal_release();
        result
    }

    pub(super) fn send_connected(
        &self,
        socket: &Socket,
        buffers: &[IoSlice<'_>],
    ) -> io::Result<usize> {
        #[cfg(all(test, not(miri)))]
        if let Self::Test(backend) = self {
            return backend.send_connected(socket, buffers);
        }
        let operation = audited_operation(SocketSend);
        let result = match buffers {
            [only] => socket.send(only),
            _ => socket.send_vectored(buffers),
        };
        operation.terminal_release();
        result
    }

    pub(super) fn send_unconnected(
        &self,
        socket: &Socket,
        buffers: &[IoSlice<'_>],
        destination: &SockAddr,
    ) -> io::Result<usize> {
        #[cfg(all(test, not(miri)))]
        if let Self::Test(backend) = self {
            return backend.send_unconnected(socket, buffers, destination);
        }
        let operation = audited_operation(SocketSend);
        let result = match buffers {
            [only] => socket.send_to(only, destination),
            _ => socket.send_to_vectored(buffers, destination),
        };
        operation.terminal_release();
        result
    }
}

#[cfg(all(test, not(loom), not(miri)))]
mod tests {
    use crate::allocation_test_support::count_allocations;
    use crate::net::managed_socket::realtime_send::ManagedRealtimePrestageOutcomeV1::Prepared;
    use crate::net::managed_socket::realtime_send::{
        modeled_realtime_claim_time_v1, with_modeled_realtime_claim_time,
    };
    use crate::net::managed_socket::test_support::{FakeBackend, fake_socket};
    use crate::net::managed_socket::{ManagedSocket, PreparedWorkerSocketIoOwnerV1};
    use crate::worker_support::{IcmpRealtimeScheduleV1, UtcPhaseAnchorV1};
    use pkthere_runtime_profile::CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
    use pkthere_socket_policy::v1::{PeerVerification, SocketRole};
    use socket2::{SockAddr, Socket};
    use std::io::IoSlice;
    use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    #[test]
    #[doc = "pkthere-allocation-supplement|prepared-system-message-vectors-v1"]
    fn prepared_system_message_preserves_vectors_without_allocation() {
        for connected in [false, true] {
            let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            receiver
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            let destination = receiver.local_addr().unwrap();
            let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let local = sender.local_addr().unwrap();
            if connected {
                sender.connect(destination).unwrap();
            }
            let socket = if connected {
                ManagedSocket::from_connected(Socket::from(sender), destination, local)
            } else {
                ManagedSocket::from_unconnected(
                    Socket::from(sender),
                    PeerVerification::RequirePeerAddr,
                    local,
                )
            }
            .unwrap();
            socket.configure_worker_io_lanes(1).unwrap();
            socket
                .bind_authority_identity(SocketRole::Listener, 0, 1, false)
                .unwrap();
            let mut owner = PreparedWorkerSocketIoOwnerV1::prepare(&socket, 0)
                .unwrap()
                .activate();
            let lease = owner.acquire_send_lease().unwrap();
            let destination = SockAddr::from(destination);
            let buffers = [IoSlice::new(b"prepared-"), IoSlice::new(b"vectors")];
            let (sent, allocations) = count_allocations(|| {
                let inner = lease.authority.retained_inner();
                let prepared = inner
                    .backend
                    .prepare_realtime(&buffers, if connected { None } else { Some(&destination) });
                let descriptor = inner.descriptor.borrow(lease.authority.active_io());
                prepared.send(descriptor.expect("active descriptor"))
            });
            assert_eq!(allocations, 0);
            assert_eq!(sent.unwrap(), 16);
            lease.release();
            let mut received = [0; 32];
            let length = receiver.recv(&mut received).unwrap();
            assert_eq!(&received[..length], b"prepared-vectors");
            owner.into_retired_control_plane().unwrap();
            socket.terminal_release();
        }
    }

    #[test]
    #[doc = "pkthere-allocation-supplement|late-backend-preparation-final-gate-v1"]
    fn late_backend_preparation_cannot_cross_the_final_syscall_gate() {
        let rate = CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
        let period = Duration::from_nanos(1_000_000_000 / u64::from(rate));
        let backend = Arc::new(FakeBackend::default());
        backend.state.lock().unwrap().realtime_preparation_delay = period;
        let socket = fake_socket(Arc::clone(&backend));
        let mut owner = PreparedWorkerSocketIoOwnerV1::prepare(&socket, 0)
            .unwrap()
            .activate();
        let lease = owner.acquire_send_lease().unwrap();
        let origin = Instant::now() + period * 4;
        let anchor = UtcPhaseAnchorV1::modeled(0, origin);
        let schedule = IcmpRealtimeScheduleV1::new(rate, 0, 1, anchor, origin).unwrap();
        let lane = schedule.socket_worker_lane();
        let direction = schedule.transmit_direction();
        let mut schedule = Some(schedule);
        let destination = SockAddr::from(SocketAddr::from((Ipv4Addr::LOCALHOST, 2198)));
        let buffers = [IoSlice::new(b"must-not-send")];
        let (terminal, allocations) = count_allocations(|| {
            let Prepared { transaction, .. } =
                lease.prestage_realtime_send(lane, direction, &buffers, &destination)
            else {
                panic!("valid prestage rejected")
            };
            with_modeled_realtime_claim_time(
                transaction,
                modeled_realtime_claim_time_v1(origin + period - period / 8),
            )
            .bind_schedule(&mut schedule)
            .submit()
        });
        assert_eq!(allocations, 0);
        assert!(!terminal.syscall_submitted());
        assert!(terminal.into_completion().result().is_err());
        assert!(backend.state.lock().unwrap().calls.is_empty());
        let evidence = schedule.as_ref().unwrap().audit_evidence();
        assert_eq!(evidence.assigned_slots, 1);
        assert_eq!(evidence.descriptor_acquire_late, 1);
        drop(schedule.take());
        owner.into_retired_control_plane().unwrap();
        socket.terminal_release();
    }
}
