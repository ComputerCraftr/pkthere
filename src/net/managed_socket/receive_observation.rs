#[cfg(all(test, not(miri)))]
use super::ReceivedPacket;
use super::{
    BoundManagedReceiveSyscallV1, IoKind, ManagedBoundReceiveObservationV1,
    ManagedClassifiedReceiveObservationV1, ManagedControlReceiveEvidenceV1,
    ManagedReadinessObservationV1, ManagedReadinessV1, ManagedReceiveObservationV1, ReceiveBuffer,
    receive,
};
use crate::flow_state::ControlObservationGuardV1;
use crate::flow_state::FlowAdmissionSnapshot;
use crate::flow_state::PollingControlObservationV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::worker_support::AdmittedWirePacket;
use pkthere_socket_policy::v1::ReceiveSyscall;
use std::io;
use std::mem::ManuallyDrop;

impl<'socket> ManagedReadinessObservationV1<'socket> {
    pub(crate) const fn flags(&self) -> (bool, bool) {
        (self.packet_ready, self.wake_ready)
    }

    /// Cancels advisory readiness without releasing any live gate or resource.
    pub(crate) fn release(self) {}

    /// Nonblocking reacquisition after flow admission, in FlowRead -> SocketIo
    /// order. Readiness is only a hint; recv remains the authoritative operation.
    pub(crate) fn revalidate(self) -> io::Result<ManagedReadinessV1<'socket>> {
        let lane = self.owner.lane();
        let borrow = self.owner.borrow_for(self.socket)?;
        let lease = self
            .socket
            .acquire_io_lease(IoKind::Receive, lane, Some(borrow))?;
        if lease.epoch() != self.epoch {
            lease.release();
            return Err(io::ErrorKind::WouldBlock.into());
        }
        Ok(ManagedReadinessV1 {
            lease,
            packet_ready: self.packet_ready,
            wake_ready: self.wake_ready,
        })
    }
}

impl ManagedReceiveObservationV1 {
    #[cfg(all(test, not(miri)))]
    pub(crate) fn packet_bytes_for_test<'buffer, const CAPACITY: usize>(
        &self,
        buffer: &'buffer ReceiveBuffer<CAPACITY>,
    ) -> io::Result<&'buffer [u8]> {
        buffer.initialized_prefix(self.packet.length())
    }

    pub(crate) const fn received_at(&self) -> std::time::Instant {
        self.received_at
    }

    #[cfg(all(test, not(miri)))]
    pub(crate) fn into_packet_for_test<'buffer, const CAPACITY: usize>(
        self,
        buffer: &'buffer ReceiveBuffer<CAPACITY>,
    ) -> io::Result<ReceivedPacket<'buffer>> {
        self.packet.into_packet_for_test(buffer)
    }

    pub(crate) fn bind_control<'flow>(
        self,
        polling: PollingControlObservationV1<'flow>,
    ) -> ManagedBoundReceiveObservationV1<'flow> {
        let control = polling.receive_succeeded(ManagedControlReceiveEvidenceV1 {
            received_at: self.received_at,
        });
        ManagedBoundReceiveObservationV1 {
            packet: Some(ManuallyDrop::new(self.packet)),
            received_at: self.received_at,
            connected: self.connected,
            topology_epoch: self.topology_epoch,
            control: Some(ManuallyDrop::new(control)),
        }
    }

    pub(crate) fn without_control<'flow>(self) -> ManagedBoundReceiveObservationV1<'flow> {
        ManagedBoundReceiveObservationV1 {
            packet: Some(ManuallyDrop::new(self.packet)),
            received_at: self.received_at,
            connected: self.connected,
            topology_epoch: self.topology_epoch,
            control: None,
        }
    }
}

impl<'flow> ManagedBoundReceiveObservationV1<'flow> {
    pub(crate) fn packet_length(&self) -> usize {
        self.packet
            .as_deref()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("bound receive lost its exact packet")
            })
            .length()
    }

    pub(crate) fn packet_source(&self) -> Option<std::net::SocketAddr> {
        self.packet
            .as_deref()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("bound receive lost its exact packet")
            })
            .source()
    }

    pub(crate) const fn received_at(&self) -> std::time::Instant {
        self.received_at
    }

    pub(crate) const fn connected(&self) -> bool {
        self.connected
    }

    pub(crate) const fn topology_epoch(&self) -> u64 {
        self.topology_epoch
    }

    pub(crate) fn reject_before_classification(mut self) -> std::io::Result<()> {
        if let Some(control) = self.control.take() {
            ManuallyDrop::into_inner(control).reject_before_classification()?;
        }
        let _packet = ManuallyDrop::into_inner(self.packet.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("rejected receive lost its exact packet")
        }));
        Ok(())
    }

    pub(crate) fn classify_admitted(
        mut self,
        admitted: &AdmittedWirePacket<'_>,
        snapshot: &FlowAdmissionSnapshot,
    ) -> ManagedClassifiedReceiveObservationV1<'flow> {
        let classification = self
            .control
            .take()
            .map(|control| ManuallyDrop::into_inner(control).classify_admitted(admitted, snapshot))
            .transpose();
        let (control, classification_error) = match classification {
            Ok(control) => (control.flatten().map(ManuallyDrop::new), None),
            Err(error) => (None, Some(error)),
        };
        ManagedClassifiedReceiveObservationV1 {
            packet: self.packet.take(),
            control,
            classification_error,
        }
    }

    pub(crate) fn classify_unadmitted(mut self) -> ManagedClassifiedReceiveObservationV1<'flow> {
        let classification = self
            .control
            .take()
            .map(|control| ManuallyDrop::into_inner(control).classify_unadmitted())
            .transpose();
        let (control, classification_error) = match classification {
            Ok(control) => (control.flatten().map(ManuallyDrop::new), None),
            Err(error) => (None, Some(error)),
        };
        ManagedClassifiedReceiveObservationV1 {
            packet: self.packet.take(),
            control,
            classification_error,
        }
    }
}

impl<'flow> ManagedClassifiedReceiveObservationV1<'flow> {
    pub(crate) const fn classification_failed(&self) -> bool {
        self.classification_error.is_some()
    }

    pub(crate) fn into_classification_failure(mut self) -> std::io::Error {
        let _packet = ManuallyDrop::into_inner(self.packet.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "failed receive classification lost its exact packet",
            )
        }));
        self.classification_error.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "successful receive classification was consumed as failure",
            )
        })
    }

    pub(crate) fn packet_length(&self) -> usize {
        self.packet
            .as_deref()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("classified receive lost its exact packet")
            })
            .length()
    }

    pub(crate) fn transfer_control_to_admitted_packet(
        mut self,
    ) -> Option<ControlObservationGuardV1<'flow>> {
        let _packet = ManuallyDrop::into_inner(self.packet.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("completed receive lost its exact packet")
        }));
        self.control.take().map(ManuallyDrop::into_inner)
    }

    pub(crate) fn reject_after_classification(mut self) -> std::io::Result<()> {
        if let Some(control) = self.control.take() {
            ManuallyDrop::into_inner(control).release_unhandled()?;
        }
        let _packet = ManuallyDrop::into_inner(self.packet.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("terminal receive lost its exact packet")
        }));
        Ok(())
    }
}

impl ManagedControlReceiveEvidenceV1 {
    pub(crate) const fn observed_at(&self) -> std::time::Instant {
        self.received_at
    }
}

impl<'socket> ManagedReadinessV1<'socket> {
    pub(crate) fn connected(&self) -> bool {
        self.lease.connected()
    }

    pub(crate) fn bind_receive<'buffer, const CAPACITY: usize>(
        self,
        buffer: &'buffer mut ReceiveBuffer<CAPACITY>,
        syscall: ReceiveSyscall,
        oversize: pkthere_socket_policy::v1::ReceiveOversizePolicyV1,
    ) -> BoundManagedReceiveSyscallV1<'socket, 'buffer, CAPACITY> {
        BoundManagedReceiveSyscallV1 {
            readiness: self,
            buffer,
            syscall,
            oversize,
        }
    }

    pub(crate) fn release(self) {
        self.lease.release();
    }
}

impl<const CAPACITY: usize> BoundManagedReceiveSyscallV1<'_, '_, CAPACITY> {
    pub(crate) fn execute(self) -> io::Result<Option<ManagedReceiveObservationV1>> {
        let Self {
            readiness,
            buffer,
            syscall,
            oversize,
        } = self;
        let (packet_ready, wake_ready) = readiness.flags();
        if !packet_ready || wake_ready {
            readiness.lease.release();
            return Ok(None);
        }
        let connected = readiness.lease.connected();
        let topology_epoch = readiness.lease.epoch();
        let packet = receive::receive(readiness.lease.descriptor(), syscall, oversize, buffer).map(
            |packet| {
                receive::ReceivedPacketMetadataV1::from_receive(packet.bytes.len(), packet.source)
            },
        );
        readiness.lease.release();
        let packet = packet?;
        let received_at = std::time::Instant::now();
        Ok(Some(ManagedReceiveObservationV1 {
            packet,
            received_at,
            connected,
            topology_epoch,
        }))
    }
}
#[cfg(all(test, not(loom), not(miri)))]
mod readiness_wait_tests {
    use super::super::test_support::ProductionIoTestExt;
    use super::super::{
        IoKind, ManagedSocket, ManagedSocketError, PreparedWorkerSocketIoOwnerV1,
        ReadinessPollPinV1, SocketIoLane, platform,
    };
    use crate::allocation_test_support::count_allocations;
    use crate::authority::{audit_failed_for_test, first_audit_violation_code_for_test};
    use pkthere_socket_policy::v1::{PeerVerification, SocketRole};
    use socket2::Socket;
    use std::io;
    use std::net::{Ipv4Addr, UdpSocket};
    use std::process::Command;
    use std::sync::mpsc;
    use std::thread;
    use std::time::{Duration, Instant};

    fn managed(socket: UdpSocket) -> ManagedSocket {
        let local = socket.local_addr().expect("local socket address");
        let socket = ManagedSocket::from_unconnected(
            Socket::from(socket),
            PeerVerification::RequirePeerAddr,
            local,
        )
        .expect("managed receive socket");
        socket.configure_worker_io_lanes(1).expect("worker lane");
        socket
            .bind_authority_identity(SocketRole::Listener, 0, 1, false)
            .expect("exact socket authority");
        socket
    }

    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-net-managed-socket-readinesspollpin-drop|drop"]
    fn abandoned_readiness_pin_emits_only_fixed_allocation_free_evidence() {
        const CHILD: &str = "PKTHERE_READINESS_PIN_ABANDON_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let status = Command::new(std::env::current_exe().expect("test executable"))
                .args(["--exact", "net::managed_socket::receive_observation::readiness_wait_tests::abandoned_readiness_pin_emits_only_fixed_allocation_free_evidence"])
                .env(CHILD, "1")
                .status().expect("run isolated abandonment test");
            assert!(status.success(), "isolated abandonment test failed");
            return;
        }
        let socket = managed(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind listener"));
        let mut owner = PreparedWorkerSocketIoOwnerV1::prepare(&socket, 0)
            .expect("prepare worker owner")
            .activate();
        let borrow = owner.borrow_for(&socket).expect("bind worker lane");
        let lease = socket
            .acquire_io_lease(IoKind::Receive, SocketIoLane::Worker(0), Some(borrow))
            .expect("acquire readiness lane");
        let pin: ReadinessPollPinV1<'_> = lease.into_readiness_pin();
        let ((), allocations) = count_allocations(|| drop(pin));
        assert_eq!(allocations, 0);
        // The test intentionally abandons the armed lane, so it cannot be
        // returned as a normal worker resource.
        std::mem::forget(owner);
        std::mem::forget(socket);
    }

    #[test]
    fn readiness_pin_blocks_physical_retirement_until_kernel_wait_returns() {
        let original = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind listener");
        let address = original.local_addr().expect("listener address");
        let socket = managed(original);
        let waiter_socket = socket.clone();
        let wake = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("wake receiver");
        let wake_address = wake.local_addr().expect("wake address");
        let notifier = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("wake sender");
        let (pinned_tx, pinned_rx) = mpsc::channel();
        let (poll_tx, poll_rx) = mpsc::channel();
        let waiter = thread::spawn(move || {
            let mut owner = PreparedWorkerSocketIoOwnerV1::prepare(&waiter_socket, 0)
                .expect("prepare worker owner")
                .activate();
            let borrow = owner.borrow_for(&waiter_socket).expect("bind worker lane");
            let lease = waiter_socket
                .acquire_io_lease(IoKind::Receive, SocketIoLane::Worker(0), Some(borrow))
                .expect("acquire exact descriptor");
            let registration = platform::PreparedReadinessPollV1::capture(lease.descriptor());
            let pin = lease.into_readiness_pin();
            pinned_tx.send(()).expect("publish exact readiness pin");
            poll_rx.recv().expect("start kernel poll");
            let result = registration
                .wait_until(&wake, Instant::now() + Duration::from_secs(5))
                .expect("wait for wake");
            pin.release();
            assert_eq!(result, (false, true));
            owner
                .into_retired_control_plane()
                .expect("return worker owner");
            waiter_socket.terminal_release();
        });
        pinned_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("exact readiness pin did not activate");
        assert!(matches!(
            socket.reserve_replacement(),
            Err(ManagedSocketError::TopologyBusy { .. })
        ));
        notifier.send_to(b"wake", wake_address).expect("wake poll");
        poll_tx.send(()).expect("release poller");
        waiter.join().expect("join waiter");
        socket.retire().expect("retire after poll drains");
        let replacement =
            UdpSocket::bind(address).expect("bind replacement after physical poll release");
        drop(replacement);
        socket.terminal_release();
    }

    #[test]
    #[doc = "pkthere-allocation-supplement|prepared-advisory-wait-epoch-release-v1"]
    fn prepared_advisory_wait_releases_io_before_epoch_replacement() {
        let socket = managed(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap());
        let wake = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut owner = PreparedWorkerSocketIoOwnerV1::prepare(&socket, 0)
            .unwrap()
            .activate();
        let (prepared, allocations) =
            count_allocations(|| socket.prepare_readiness_poll(&mut owner).unwrap());
        assert_eq!(allocations, 0);
        assert!(
            !audit_failed_for_test(),
            "prepare first audit violation: {:#x}",
            first_audit_violation_code_for_test()
        );
        assert!(!socket.io_lane_active_for_test(SocketIoLane::Worker(0)));
        socket
            .reserve_replacement()
            .expect("no receive lease spans staged wait")
            .commit()
            .expect("advance actual socket epoch");
        let started = Instant::now();
        let ((), allocations) =
            count_allocations(|| match prepared.wait(&wake, Duration::from_millis(2)) {
                Err(error) => assert_eq!(error.kind(), io::ErrorKind::WouldBlock),
                Ok(observed) => {
                    observed.release();
                    panic!("old epoch entered readiness poll");
                }
            });
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "bounded advisory wait did not return"
        );
        assert_eq!(allocations, 0);
        assert!(!socket.io_lane_active_for_test(SocketIoLane::Worker(0)));
        assert!(
            !audit_failed_for_test(),
            "first audit violation: {:#x}",
            first_audit_violation_code_for_test()
        );
        owner.into_retired_control_plane().unwrap();
        socket.terminal_release();
    }

    #[test]
    #[doc = "pkthere-allocation-supplement|retired-descriptor-advisory-wait-v1"]
    fn retired_descriptor_advisory_wait_cannot_readmit_receive() {
        let socket = managed(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap());
        let wake = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut owner = PreparedWorkerSocketIoOwnerV1::prepare(&socket, 0)
            .unwrap()
            .activate();
        let prepared = socket.prepare_readiness_poll(&mut owner).unwrap();
        socket
            .retire()
            .expect("physical retirement while advisory registration retained");
        let started = Instant::now();
        let ((), allocations) =
            count_allocations(|| match prepared.wait(&wake, Duration::from_millis(2)) {
                Err(error) => assert_eq!(error.kind(), io::ErrorKind::BrokenPipe),
                Ok(observed) => {
                    observed.release();
                    panic!("retired socket entered readiness poll");
                }
            });
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(allocations, 0);
        assert!(
            !audit_failed_for_test(),
            "first audit violation: {:#x}",
            first_audit_violation_code_for_test()
        );
        owner.into_retired_control_plane().unwrap();
        socket.terminal_release();
    }

    #[cfg(unix)]
    #[test]
    fn reused_numeric_descriptor_is_only_advisory_and_preserves_foreign_packet() {
        use std::os::fd::AsRawFd;
        const CHILD: &str = "PKTHERE_READINESS_REUSE_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "net::managed_socket::receive_observation::readiness_wait_tests::reused_numeric_descriptor_is_only_advisory_and_preserves_foreign_packet", "--test-threads=1"])
                .env(CHILD, "1").spawn().expect("isolated descriptor reuse process");
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    assert!(status.success(), "actual descriptor reuse child failed");
                    break;
                }
                if Instant::now() >= deadline {
                    child.kill().unwrap();
                    child.wait().unwrap();
                    panic!("descriptor reuse child exceeded fixed deadline");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        } else {
            // Isolation makes allocation of the freshly closed lowest descriptor
            // deterministic without dup2, unsafe code, or a raw production API.
            let wake = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let original = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let descriptor = original.as_raw_fd();
            let socket = managed(original);
            let mut owner = PreparedWorkerSocketIoOwnerV1::prepare(&socket, 0)
                .unwrap()
                .activate();
            let prepared = socket.prepare_readiness_poll(&mut owner).unwrap();
            socket.retire().unwrap();
            let foreign = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            assert_eq!(
                foreign.as_raw_fd(),
                descriptor,
                "fixture must exercise actual numeric reuse"
            );
            foreign
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            foreign
                .send_to(b"foreign", foreign.local_addr().unwrap())
                .unwrap();
            let mut bytes = [0; 7];
            assert_eq!(foreign.peek(&mut bytes).unwrap(), 7);
            let ((), allocations) =
                count_allocations(|| match prepared.wait(&wake, Duration::from_millis(2)) {
                    Err(error) => assert_eq!(error.kind(), io::ErrorKind::BrokenPipe),
                    Ok(observed) => {
                        observed.release();
                        panic!("reused descriptor entered foreign readiness poll");
                    }
                });
            assert_eq!(allocations, 0);
            assert_eq!(foreign.recv(&mut bytes).unwrap(), 7);
            assert_eq!(&bytes, b"foreign");
            assert!(
                !audit_failed_for_test(),
                "first audit violation: {:#x}",
                first_audit_violation_code_for_test()
            );
            owner.into_retired_control_plane().unwrap();
            socket.terminal_release();
        }
    }
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod receive_observation_core_loom {
    use crate::net::managed_socket::receive_observation::receive::ReceivedPacketMetadataV1;

    use super::ManagedReceiveObservationV1;
    use loom::sync::Arc;
    use loom::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use loom::thread;

    #[must_use]
    #[doc = "pkthere-semantic-classification|consuming-transaction"]
    struct ModeledReceiveSyscallV1 {
        length: usize,
    }

    impl ModeledReceiveSyscallV1 {
        fn execute(self) -> ManagedReceiveObservationV1 {
            ManagedReceiveObservationV1 {
                packet: ReceivedPacketMetadataV1::for_model(self.length),
                received_at: std::time::Instant::now(),
                connected: true,
                topology_epoch: 41,
            }
        }
    }

    fn observation() -> ManagedReceiveObservationV1 {
        ModeledReceiveSyscallV1 { length: 4 }.execute()
    }

    #[test]
    #[doc = "pkthere-evidence|managed-receive-exact-consuming-owner|WORKER-PACKET-FINALITY-001|production-core|loom"]
    fn production_managed_receive_observation_has_one_exact_terminal_owner() {
        loom::model(|| {
            let start = Arc::new(AtomicBool::new(false));
            let terminals = Arc::new(AtomicUsize::new(0));
            let actor_start = Arc::clone(&start);
            let actor_terminals = Arc::clone(&terminals);
            let exact = observation();
            let actor = thread::spawn(move || {
                while !actor_start.load(Ordering::Acquire) {
                    thread::yield_now();
                }
                exact
                    .without_control::<'static>()
                    .reject_before_classification()
                    .expect("consume the exact receive");
                actor_terminals.fetch_add(1, Ordering::Release);
            });
            let observer_start = Arc::clone(&start);
            let observer_terminals = Arc::clone(&terminals);
            let observer = thread::spawn(move || {
                observer_start.store(true, Ordering::Release);
                while observer_terminals.load(Ordering::Acquire) == 0 {
                    thread::yield_now();
                }
                assert_eq!(observer_terminals.load(Ordering::Acquire), 1);
            });
            actor.join().expect("exact receive actor");
            observer.join().expect("receive terminal observer");
            assert_eq!(terminals.load(Ordering::Acquire), 1);
        });
    }

    #[test]
    #[should_panic(expected = "weakened detached receive evidence reached two terminal owners")]
    #[doc = "pkthere-evidence|managed-receive-detached-evidence-weakened|WORKER-PACKET-FINALITY-001|negative-control|loom"]
    fn weakened_detached_repeatable_receive_evidence_can_duplicate_terminal_ownership() {
        loom::model(|| {
            #[derive(Clone, Copy)]
            struct DetachedReceiveEvidenceV0 {
                received_at: std::time::Instant,
                packet_tag: u64,
                topology_epoch: u64,
            }

            let detached = DetachedReceiveEvidenceV0 {
                received_at: std::time::Instant::now(),
                packet_tag: 7,
                topology_epoch: 41,
            };
            let terminals = Arc::new(AtomicUsize::new(0));
            let left_terminals = Arc::clone(&terminals);
            let left = thread::spawn(move || {
                assert!(detached.received_at <= std::time::Instant::now());
                assert_eq!(detached.packet_tag, 7);
                assert_eq!(detached.topology_epoch, 41);
                left_terminals.fetch_add(1, Ordering::AcqRel);
            });
            let right_terminals = Arc::clone(&terminals);
            let right = thread::spawn(move || {
                assert!(detached.received_at <= std::time::Instant::now());
                assert_eq!(detached.packet_tag, 7);
                assert_eq!(detached.topology_epoch, 41);
                right_terminals.fetch_add(1, Ordering::AcqRel);
            });
            left.join().expect("left detached terminal");
            right.join().expect("right detached terminal");
            assert_ne!(
                terminals.load(Ordering::Acquire),
                2,
                "weakened detached receive evidence reached two terminal owners",
            );
        });
    }
}
