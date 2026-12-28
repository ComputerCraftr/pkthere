use crate::authority::OperationId::SocketReceive;
use crate::authority::audited_operation;
use pkthere_socket_policy::v1::{
    ReceiveOversizeMechanismV1, ReceiveOversizePolicyV1, ReceiveSyscall,
};
use socket2::Socket;
use std::io;
use std::mem::MaybeUninit;
use std::net::SocketAddr;

#[cfg(all(test, not(miri)))]
use super::{
    AssociationOperation, AssociationState, ManagedBoundReceiveObservationV1,
    ManagedClassifiedReceiveObservationV1, ManagedReceiver, ManagedSocket, ManagedSocketError,
    ManagedWakePair, SocketIoLane, test_support,
};

/// Per-worker storage for one receive operation.
pub(crate) struct ReceiveBuffer<const CAPACITY: usize> {
    pub(super) bytes: [MaybeUninit<u8>; CAPACITY],
}

impl<const CAPACITY: usize> ReceiveBuffer<CAPACITY> {
    pub(crate) const fn new() -> Self {
        Self {
            bytes: [MaybeUninit::uninit(); CAPACITY],
        }
    }

    pub(crate) fn initialized_prefix(&self, length: usize) -> io::Result<&[u8]> {
        if length > CAPACITY {
            return Err(io::ErrorKind::InvalidData.into());
        }
        // SAFETY: callers may expose only the prefix initialized by a
        // successful receive. The bounds check prevents exposing bytes beyond
        // the backing allocation.
        Ok(unsafe { std::slice::from_raw_parts(self.bytes.as_ptr().cast::<u8>(), length) })
    }
}

#[cfg(all(test, not(loom)))]
pub(crate) fn initialized_receive_buffer_for_owner_test<const CAPACITY: usize>(
    bytes: &[u8],
) -> ReceiveBuffer<CAPACITY> {
    assert!(
        bytes.len() <= CAPACITY,
        "test receive prefix exceeds capacity"
    );
    let mut buffer = ReceiveBuffer::new();
    for (slot, byte) in buffer.bytes.iter_mut().zip(bytes) {
        slot.write(*byte);
    }
    buffer
}

pub(crate) struct ReceivedPacket<'a> {
    pub(super) bytes: &'a [u8],
    pub(super) source: Option<SocketAddr>,
}

impl<'a> ReceivedPacket<'a> {
    #[inline]
    #[cfg(test)]
    pub(crate) fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    #[inline]
    #[cfg(test)]
    pub(crate) const fn source(&self) -> Option<SocketAddr> {
        self.source
    }
}

/// Owned syscall observation. The bytes remain in the exact receive-buffer
/// owner; this value carries only the prefix bound and peer identity so the
/// buffer owner can move into the next consuming typestate without a
/// self-reference.
#[must_use]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct ReceivedPacketMetadataV1 {
    length: usize,
    source: Option<SocketAddr>,
}

impl ReceivedPacketMetadataV1 {
    pub(super) const fn from_receive(length: usize, source: Option<SocketAddr>) -> Self {
        Self { length, source }
    }
}

impl ReceivedPacketMetadataV1 {
    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(super) const fn for_model(length: usize) -> Self {
        Self {
            length,
            source: None,
        }
    }

    pub(super) const fn length(&self) -> usize {
        self.length
    }

    pub(super) const fn source(&self) -> Option<SocketAddr> {
        self.source
    }

    #[cfg(all(test, not(miri)))]
    pub(super) fn into_packet_for_test<'buffer, const CAPACITY: usize>(
        self,
        buffer: &'buffer ReceiveBuffer<CAPACITY>,
    ) -> io::Result<ReceivedPacket<'buffer>> {
        Ok(ReceivedPacket {
            bytes: buffer.initialized_prefix(self.length)?,
            source: self.source,
        })
    }
}

pub(super) fn receive<'a, const CAPACITY: usize>(
    socket: &Socket,
    syscall: ReceiveSyscall,
    oversize: ReceiveOversizePolicyV1,
    buffer: &'a mut ReceiveBuffer<CAPACITY>,
) -> io::Result<ReceivedPacket<'a>> {
    if oversize.mechanism != ReceiveOversizeMechanismV1::FullCaptureRequired {
        return Err(io::ErrorKind::Unsupported.into());
    }
    if !oversize.accepts_capacity(CAPACITY) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let operation = audited_operation(SocketReceive);
    let received = match syscall {
        ReceiveSyscall::Recv => socket.recv(&mut buffer.bytes).map(|length| (length, None)),
        ReceiveSyscall::RecvFrom => {
            socket
                .recv_from(&mut buffer.bytes)
                .and_then(|(length, source)| {
                    source
                        .as_socket()
                        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))
                        .map(|source| (length, Some(source)))
                })
        }
    };
    operation.terminal_release();
    let (length, source) = received?;
    // socket2's successful recv/recv_from contract initializes exactly the
    // first `length` bytes.
    let bytes = buffer.initialized_prefix(length)?;
    Ok(ReceivedPacket { bytes, source })
}
#[cfg(test)]
mod receive_unit_tests {
    use super::{ReceiveBuffer, receive};
    use pkthere_socket_policy::v1::{
        ReceiveOversizeMechanismV1, ReceiveOversizePolicyV1, ReceiveSyscall,
    };
    use socket2::Socket;
    use std::io::ErrorKind;
    use std::net::{Ipv4Addr, UdpSocket};

    #[test]
    #[doc = "pkthere-miri|Initialized receive-buffer raw-slice boundary|pkthere|--bin|pkthere|net::managed_socket::receive::receive_unit_tests::initialized_prefix_exposes_only_initialized_bytes"]
    fn initialized_prefix_exposes_only_initialized_bytes() {
        let mut buffer = ReceiveBuffer::<4>::new();
        buffer.bytes[0].write(3);
        buffer.bytes[1].write(5);
        assert_eq!(
            buffer.initialized_prefix(2).expect("initialized prefix"),
            [3, 5]
        );
        assert!(buffer.initialized_prefix(5).is_err());
    }

    #[test]
    fn initialized_receive_prefix_handles_zero_capacity_and_reuse() {
        let mut buffer = ReceiveBuffer::<8>::new();
        assert!(
            buffer
                .initialized_prefix(0)
                .expect("zero prefix")
                .is_empty()
        );

        for (slot, byte) in buffer.bytes.iter_mut().zip(*b"12345678") {
            slot.write(byte);
        }
        assert_eq!(
            buffer.initialized_prefix(8).expect("capacity prefix"),
            b"12345678"
        );

        for (slot, byte) in buffer.bytes.iter_mut().zip(*b"new") {
            slot.write(byte);
        }
        assert_eq!(buffer.initialized_prefix(3).expect("reused prefix"), b"new");
        assert_eq!(
            buffer
                .initialized_prefix(9)
                .expect_err("oversize prefix")
                .kind(),
            ErrorKind::InvalidData
        );
    }

    #[test]
    #[doc = "pkthere-evidence|receive-full-capture-capacity|RECEIVE-TRUNCATION-EVIDENCE-001|production-core|native|net::managed_socket::receive::receive_unit_tests::receive_rejects_storage_smaller_than_the_resolved_oversize_contract_before_io"]
    fn receive_rejects_storage_smaller_than_the_resolved_oversize_contract_before_io() {
        let socket = Socket::from(
            UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind receive policy probe"),
        );
        socket
            .set_nonblocking(true)
            .expect("make receive policy probe nonblocking");
        let mut buffer = ReceiveBuffer::<4>::new();
        let error = match receive(
            &socket,
            ReceiveSyscall::RecvFrom,
            ReceiveOversizePolicyV1 {
                mechanism: ReceiveOversizeMechanismV1::FullCaptureRequired,
                maximum_datagram_bytes: 5,
                required_capture_bytes: 5,
            },
            &mut buffer,
        ) {
            Ok(_) => panic!("undersized storage reached the receive syscall"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    #[doc = "pkthere-evidence|receive-oversize-mechanism-fail-closed|RECEIVE-TRUNCATION-EVIDENCE-001|production-core|native|net::managed_socket::receive::receive_unit_tests::receive_fails_closed_for_unimplemented_oversize_evidence_mechanisms"]
    fn receive_fails_closed_for_unimplemented_oversize_evidence_mechanisms() {
        let socket = Socket::from(
            UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind oversize mechanism probe"),
        );
        socket
            .set_nonblocking(true)
            .expect("make oversize mechanism probe nonblocking");
        for mechanism in [
            ReceiveOversizeMechanismV1::SentinelByte,
            ReceiveOversizeMechanismV1::TruncationFlag,
            ReceiveOversizeMechanismV1::FullLengthReported,
            ReceiveOversizeMechanismV1::MessageTooLargeError,
        ] {
            let mut buffer = ReceiveBuffer::<4>::new();
            let result = receive(
                &socket,
                ReceiveSyscall::RecvFrom,
                ReceiveOversizePolicyV1 {
                    mechanism,
                    maximum_datagram_bytes: 4,
                    required_capture_bytes: 4,
                },
                &mut buffer,
            );
            assert!(matches!(result, Err(error) if error.kind() == ErrorKind::Unsupported));
        }
    }
}
#[cfg(all(test, not(miri)))]
mod receive_tests {
    use crate::net::managed_socket::receive::test_support::receive_observed;

    use super::{
        AssociationState, ManagedBoundReceiveObservationV1, ManagedClassifiedReceiveObservationV1,
        ManagedReceiver, ManagedSocket, ManagedSocketError, ManagedWakePair, ReceiveBuffer,
        SocketIoLane,
    };
    use crate::allocation_test_support::count_allocations;
    use crate::authority::OperationId::SocketReceive;
    use crate::authority::operation_count_for_test;
    use crate::net::managed_socket::receive::test_support::ProductionIoTestExt;
    use crate::test_timing::SHORT_CONTENTION_WAIT;
    use crate::test_timing::SOCKET_IO_TEST_WAIT;
    use pkthere_socket_policy::v1::{PeerVerification, ReceiveSyscall, SocketRole};
    use socket2::Socket;
    use std::io;
    use std::net::{Ipv4Addr, UdpSocket};
    use std::sync::{Arc, Barrier, mpsc};
    use std::thread;
    use std::time::Instant;

    const RECEIVE_WORKERS: usize = 3;

    fn full_capture<const CAPACITY: usize>() -> pkthere_socket_policy::v1::ReceiveOversizePolicyV1 {
        pkthere_socket_policy::v1::ReceiveOversizePolicyV1 {
            mechanism: pkthere_socket_policy::v1::ReceiveOversizeMechanismV1::FullCaptureRequired,
            maximum_datagram_bytes: CAPACITY,
            required_capture_bytes: CAPACITY,
        }
    }
    fn receiver() -> (ManagedSocket, std::net::SocketAddr) {
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("bind receiver");
        let local_bind = socket.local_addr().expect("receiver address");
        let port = local_bind.port();
        let address = (Ipv4Addr::LOCALHOST, port).into();
        let managed = ManagedSocket::from_unconnected(
            Socket::from(socket),
            PeerVerification::RequirePeerAddr,
            local_bind,
        )
        .expect("adopt unconnected receiver");
        managed
            .configure_worker_io_lanes(RECEIVE_WORKERS)
            .expect("configure receiver worker I/O lanes");
        managed
            .bind_authority_identity(SocketRole::Listener, 0, 1, false)
            .expect("bind receiver authority identity");
        (managed, address)
    }

    fn wait_for_packet(receiver: &ManagedSocket) {
        let wake = ManagedWakePair::new().expect("create test wake");
        let readiness = receiver
            .wait_until_readable_or_wake_control(wake.receiver(), SOCKET_IO_TEST_WAIT)
            .expect("wait for test datagram");
        let flags = readiness.flags();
        readiness.release();
        assert_eq!(flags, (true, false));
    }

    fn receive_before_deadline<const CAPACITY: usize>(
        receiver: &ManagedSocket,
        lane: SocketIoLane,
        syscall: ReceiveSyscall,
        buffer: &mut ReceiveBuffer<CAPACITY>,
    ) -> (Vec<u8>, bool) {
        loop {
            match receiver.receive_in_lane(lane, syscall, buffer) {
                Ok(packet) => return (packet.bytes().to_vec(), packet.source().is_some()),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) => panic!("receive worker syscall failed: {error}"),
            }
        }
    }

    #[test]
    fn connected_recv_has_no_source_metadata() {
        let (receiver, receiver_address) = receiver();
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind sender");
        receiver
            .connect_unconnected(sender.local_addr().expect("sender address"))
            .expect("connect receiver");
        sender
            .send_to(b"connected", receiver_address)
            .expect("send connected datagram");
        wait_for_packet(&receiver);
        let mut buffer = ReceiveBuffer::<32>::new();

        let packet = receiver
            .receive(ReceiveSyscall::Recv, &mut buffer)
            .expect("connected receive");

        assert_eq!(packet.bytes(), b"connected");
        assert!(packet.source().is_none());
        assert!(matches!(
            receiver.association(),
            AssociationState::Connected { .. }
        ));
    }

    #[test]
    fn zero_length_datagram_is_a_successful_receive() {
        let (receiver, receiver_address) = receiver();
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind sender");
        sender
            .send_to(&[], receiver_address)
            .expect("send zero-length datagram");
        wait_for_packet(&receiver);
        let mut buffer = ReceiveBuffer::<1>::new();

        let packet = receiver
            .receive(ReceiveSyscall::RecvFrom, &mut buffer)
            .expect("receive zero-length datagram");

        assert!(packet.bytes().is_empty());
        assert_eq!(
            packet.source(),
            Some(sender.local_addr().expect("sender address"))
        );
    }

    #[test]
    fn managed_receive_exposes_only_the_successful_datagram_prefix_and_source() {
        let (receiver, receiver_address) = receiver();
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind sender");
        let sender_address = sender.local_addr().expect("sender address");
        sender
            .send_to(b"managed-receive", receiver_address)
            .expect("send datagram");
        wait_for_packet(&receiver);
        let mut buffer = ReceiveBuffer::<64>::new();

        let packet = receiver
            .receive(ReceiveSyscall::RecvFrom, &mut buffer)
            .expect("receive datagram");
        assert_eq!(packet.bytes(), b"managed-receive");
        assert_eq!(packet.source(), Some(sender_address));
    }

    #[test]
    fn exact_capacity_and_reuse_never_expose_a_stale_tail() {
        let (receiver, receiver_address) = receiver();
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind sender");
        let mut buffer = ReceiveBuffer::<8>::new();
        sender
            .send_to(b"12345678", receiver_address)
            .expect("send capacity datagram");
        wait_for_packet(&receiver);
        assert_eq!(
            receiver
                .receive(ReceiveSyscall::RecvFrom, &mut buffer)
                .expect("receive capacity datagram")
                .bytes(),
            b"12345678"
        );

        sender
            .send_to(b"new", receiver_address)
            .expect("send shorter datagram");
        wait_for_packet(&receiver);
        assert_eq!(
            receiver
                .receive(ReceiveSyscall::RecvFrom, &mut buffer)
                .expect("reuse receive buffer")
                .bytes(),
            b"new"
        );
    }

    #[test]
    fn receive_buffer_can_alternate_recv_and_recv_from_without_stale_source() {
        let (receiver, receiver_address) = receiver();
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind sender");
        let sender_address = sender.local_addr().expect("sender address");
        let mut buffer = ReceiveBuffer::<16>::new();

        sender
            .send_to(b"recv", receiver_address)
            .expect("send recv datagram");
        wait_for_packet(&receiver);
        let packet = receiver
            .receive(ReceiveSyscall::Recv, &mut buffer)
            .expect("receive without source");
        assert_eq!(packet.bytes(), b"recv");
        assert!(packet.source().is_none());

        sender
            .send_to(b"recv-from", receiver_address)
            .expect("send recv-from datagram");
        wait_for_packet(&receiver);
        let packet = receiver
            .receive(ReceiveSyscall::RecvFrom, &mut buffer)
            .expect("receive with source");
        assert_eq!(packet.bytes(), b"recv-from");
        assert_eq!(packet.source(), Some(sender_address));
    }

    #[test]
    fn receive_observation_is_finalized_after_the_successful_syscall() {
        let (receiver, receiver_address) = receiver();
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind sender");
        sender
            .send_to(b"observed", receiver_address)
            .expect("send observed datagram");
        let managed_receiver = ManagedReceiver::new(&receiver);
        let mut socket_io_owner = managed_receiver
            .prepare_worker_socket_io_owner(0)
            .expect("prepare receive descriptor owner");
        let wake = ManagedWakePair::new().expect("create observation wake");
        let readiness = managed_receiver
            .wait_until_readable_or_wake(&mut socket_io_owner, wake.receiver(), SOCKET_IO_TEST_WAIT)
            .expect("wait for observed datagram")
            .revalidate()
            .expect("revalidate observed datagram");
        let mut buffer = ReceiveBuffer::<16>::new();
        let before_receive = Instant::now();
        let receive_operations = operation_count_for_test(SocketReceive);

        let observation = receive_observed(
            readiness,
            &mut buffer,
            ReceiveSyscall::RecvFrom,
            full_capture::<16>(),
        )
        .expect("observed receive")
        .expect("readable datagram");
        let observed_at = observation.received_at();
        let after_receive = Instant::now();

        assert_eq!(
            crate::authority::operation_count_for_test(
                crate::authority::OperationId::SocketReceive
            ),
            receive_operations + 1,
            "one kernel receive must enter exactly one audited operation scope",
        );
        assert_eq!(
            observation
                .packet_bytes_for_test(&buffer)
                .expect("validated observed prefix"),
            b"observed"
        );
        assert!(observed_at >= before_receive);
        assert!(observed_at <= after_receive);
        socket_io_owner
            .into_retired_control_plane()
            .expect("retire observation descriptor owner");
    }

    #[test]
    #[doc = "pkthere-evidence|managed-receive-consuming-core-zero-allocation|WORKER-PACKET-FINALITY-001|production-core|native|net::managed_socket::receive::receive_tests::managed_receive_consuming_core_allocates_nothing_after_syscall"]
    #[doc = "pkthere-allocation-supplement|managed-receive-consuming-terminal-v1"]
    fn managed_receive_consuming_core_allocates_nothing_after_syscall() {
        let (receiver, receiver_address) = receiver();
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind sender");
        sender
            .send_to(b"exact-observation", receiver_address)
            .expect("send exact observation");
        let managed_receiver = ManagedReceiver::new(&receiver);
        let mut socket_io_owner = managed_receiver
            .prepare_worker_socket_io_owner(0)
            .expect("prepare receive descriptor owner");
        let wake = ManagedWakePair::new().expect("create observation wake");
        let readiness = managed_receiver
            .wait_until_readable_or_wake(&mut socket_io_owner, wake.receiver(), SOCKET_IO_TEST_WAIT)
            .expect("wait for exact observation")
            .revalidate()
            .expect("revalidate exact observation");
        let mut buffer = ReceiveBuffer::<32>::new();
        let observation = receive_observed(
            readiness,
            &mut buffer,
            ReceiveSyscall::RecvFrom,
            full_capture::<32>(),
        )
        .expect("receive exact observation")
        .expect("readable exact observation");

        let (terminal, allocations) = count_allocations(|| {
            observation
                .without_control::<'static>()
                .reject_before_classification()
        });

        assert_eq!(
            allocations, 0,
            "consuming receive terminal must not allocate"
        );
        terminal.expect("terminalize exact observation");
        socket_io_owner
            .into_retired_control_plane()
            .expect("retire observation descriptor owner");
    }

    #[test]
    #[doc = "pkthere-evidence|managed-receive-abandonment-fixed-zero-allocation|WORKER-PACKET-FINALITY-001|production-core|native|net::managed_socket::receive::receive_tests::managed_receive_abandonment_has_no_allocating_or_rich_cleanup"]
    #[doc = "pkthere-allocation-evidence|allocation-drop-net-managed-socket-managedboundreceiveobservation-drop|drop"]
    fn managed_receive_abandonment_has_no_allocating_or_rich_cleanup() {
        let (receiver, receiver_address) = receiver();
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind sender");
        sender
            .send_to(b"retained", receiver_address)
            .expect("send retained observation");
        let managed_receiver = ManagedReceiver::new(&receiver);
        let mut socket_io_owner = managed_receiver
            .prepare_worker_socket_io_owner(0)
            .expect("prepare receive descriptor owner");
        let wake = ManagedWakePair::new().expect("create observation wake");
        let readiness = managed_receiver
            .wait_until_readable_or_wake(&mut socket_io_owner, wake.receiver(), SOCKET_IO_TEST_WAIT)
            .expect("wait for retained observation")
            .revalidate()
            .expect("revalidate retained observation");
        let mut buffer = ReceiveBuffer::<16>::new();
        let observation: ManagedBoundReceiveObservationV1<'static> = receive_observed(
            readiness,
            &mut buffer,
            ReceiveSyscall::RecvFrom,
            full_capture::<16>(),
        )
        .expect("receive retained observation")
        .expect("readable retained observation")
        .without_control::<'static>();

        let ((), allocations) = count_allocations(|| drop(observation));

        assert_eq!(
            allocations, 0,
            "abandonment Drop must remain fixed and allocation-free"
        );
        assert_eq!(
            buffer
                .initialized_prefix(8)
                .expect("retained receive bytes"),
            b"retained",
            "abandonment must not run packet or buffer cleanup",
        );
        socket_io_owner
            .into_retired_control_plane()
            .expect("retire observation descriptor owner");
    }

    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-net-managed-socket-managedclassifiedreceiveobservation-drop|drop"]
    fn classified_receive_abandonment_is_allocation_free_and_retains_packet_storage() {
        let (receiver, receiver_address) = receiver();
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind sender");
        sender
            .send_to(b"classified-retained", receiver_address)
            .expect("send retained observation");
        let managed_receiver = ManagedReceiver::new(&receiver);
        let mut socket_io_owner = managed_receiver
            .prepare_worker_socket_io_owner(0)
            .expect("prepare descriptor owner");
        let wake = ManagedWakePair::new().expect("create wake");
        let readiness = managed_receiver
            .wait_until_readable_or_wake(&mut socket_io_owner, wake.receiver(), SOCKET_IO_TEST_WAIT)
            .expect("wait for retained observation")
            .revalidate()
            .expect("revalidate retained observation");
        let mut buffer = ReceiveBuffer::<32>::new();
        let observation: ManagedClassifiedReceiveObservationV1<'static> = receive_observed(
            readiness,
            &mut buffer,
            ReceiveSyscall::RecvFrom,
            full_capture::<32>(),
        )
        .expect("receive retained observation")
        .expect("readable retained observation")
        .without_control::<'static>()
        .classify_unadmitted();

        let ((), allocations) = count_allocations(|| drop(observation));

        assert_eq!(allocations, 0);
        assert_eq!(
            buffer
                .initialized_prefix(b"classified-retained".len())
                .expect("retained packet bytes"),
            b"classified-retained"
        );
        socket_io_owner
            .into_retired_control_plane()
            .expect("retire descriptor owner");
    }

    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-net-managed-socket-managedreceiver-drop|drop"]
    fn managed_receiver_abandonment_is_allocation_free_and_retains_refcount_owner() {
        let (socket, _) = receiver();
        let receiver: ManagedReceiver = ManagedReceiver::new(&socket);
        assert_eq!(Arc::strong_count(&socket.inner), 2);

        let ((), allocations) = count_allocations(|| drop(receiver));

        assert_eq!(allocations, 0);
        assert_eq!(Arc::strong_count(&socket.inner), 2);
        socket.terminal_release();
    }

    #[test]
    #[doc = "pkthere-evidence|icmp-realtime-submillisecond-readiness-probe|ICMP-SLOT-ADMISSION-GUARD-001|production-core|native|net::managed_socket::receive::receive_tests::sub_millisecond_realtime_wait_observes_already_ready_input"]
    fn sub_millisecond_realtime_wait_observes_already_ready_input() {
        let (receiver, receiver_address) = receiver();
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind sender");
        sender
            .send_to(b"realtime-ready", receiver_address)
            .expect("queue realtime probe datagram");
        wait_for_packet(&receiver);
        let managed_receiver = ManagedReceiver::new(&receiver);
        let mut socket_io_owner = managed_receiver
            .prepare_worker_socket_io_owner(0)
            .expect("prepare realtime descriptor owner");
        let wake = ManagedWakePair::new().expect("create realtime wake");

        let started = Instant::now();
        let readiness = managed_receiver
            .wait_until_readable_or_wake(
                &mut socket_io_owner,
                wake.receiver(),
                std::time::Duration::from_micros(100),
            )
            .expect("perform high-resolution realtime readiness wait");

        assert!(readiness.flags().0, "queued packet must be observed");
        assert!(
            started.elapsed() < crate::test_timing::SHORT_CONTENTION_WAIT,
            "already-ready input must not wait for the sub-millisecond deadline"
        );
        readiness.release();
        socket_io_owner
            .into_retired_control_plane()
            .expect("retire realtime descriptor owner");
    }

    #[test]
    fn association_transition_cannot_change_receive_syscall_evidence_mid_packet() {
        let (receiver, receiver_address) = receiver();
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind sender");
        receiver
            .connect_unconnected(sender.local_addr().expect("sender address"))
            .expect("connect receiver");
        sender
            .send_to(b"association-stable", receiver_address)
            .expect("send receive fixture");
        wait_for_packet(&receiver);

        let receiving = receiver.clone();
        let (observation_tx, observation_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let receive_thread = thread::spawn(move || {
            let managed_receiver = ManagedReceiver::new(&receiving);
            let mut socket_io_owner = managed_receiver
                .prepare_worker_socket_io_owner(0)
                .expect("prepare receive descriptor owner");
            let wake = ManagedWakePair::new().expect("create receive observation wake");
            let readiness = managed_receiver
                .wait_until_readable_or_wake(
                    &mut socket_io_owner,
                    wake.receiver(),
                    SOCKET_IO_TEST_WAIT,
                )
                .expect("wait with production receive authority")
                .revalidate()
                .expect("acquire production receive authority");
            assert!(readiness.connected());
            observation_tx.send(()).expect("publish observation");
            release_rx.recv().expect("release receive");
            let mut buffer = ReceiveBuffer::<32>::new();
            let payload = receive_observed(
                readiness,
                &mut buffer,
                ReceiveSyscall::Recv,
                full_capture::<32>(),
            )
            .expect("observed receive")
            .expect("queued packet")
            .into_packet_for_test(&buffer)
            .expect("validated queued packet prefix")
            .bytes()
            .to_vec();
            socket_io_owner
                .into_retired_control_plane()
                .expect("retire receive descriptor owner");
            payload
        });
        observation_rx
            .recv_timeout(SOCKET_IO_TEST_WAIT)
            .expect("receive reached observation boundary");

        let transitioning = receiver.clone();
        let (transition_tx, transition_rx) = mpsc::channel();
        let transition_thread = thread::spawn(move || {
            let result = transitioning.disconnect_connected();
            transition_tx.send(result).expect("publish transition");
        });
        let contended_transition = transition_rx.recv_timeout(SHORT_CONTENTION_WAIT);
        assert!(matches!(
            contended_transition,
            Ok(Err(ManagedSocketError::TopologyBusy {
                operation: super::AssociationOperation::Disconnect,
                ..
            }))
        ));

        release_tx.send(()).expect("release receive");
        assert_eq!(
            receive_thread.join().expect("join receive"),
            b"association-stable"
        );
        transition_thread.join().expect("join contended transition");
        let transition = receiver.disconnect_connected();
        match transition {
            Ok(()) => assert!(matches!(
                receiver.association(),
                AssociationState::Unconnected { .. }
            )),
            Err(ManagedSocketError::DisconnectChangedUnexpectedly { .. }) => assert!(matches!(
                receiver.association(),
                AssociationState::Retired { .. }
            )),
            Err(error) => panic!("unexpected disconnect result after receive drained: {error}"),
        }
    }

    #[test]
    fn stable_receive_does_not_acquire_the_transition_mutex() {
        let (receiver, receiver_address) = receiver();
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind sender");
        sender
            .send_to(b"mutex-free-receive", receiver_address)
            .expect("send receive fixture");
        wait_for_packet(&receiver);

        let transition_guard = receiver
            .inner
            .association_state
            .try_claim()
            .expect("hold transition CAS ownership");
        let receiving = receiver.clone();
        let (result_tx, result_rx) = mpsc::channel();
        let receive_thread = thread::spawn(move || {
            let mut buffer = ReceiveBuffer::<32>::new();
            result_tx
                .send(
                    receiving
                        .receive(ReceiveSyscall::RecvFrom, &mut buffer)
                        .map(|packet| packet.bytes().to_vec()),
                )
                .expect("publish receive result");
        });

        let payload = result_rx
            .recv_timeout(SOCKET_IO_TEST_WAIT)
            .expect("receive must not wait for the association owner")
            .expect("receive queued datagram");
        transition_guard.release();
        receive_thread.join().expect("join receive worker");
        assert_eq!(payload, b"mutex-free-receive");
    }

    #[test]
    fn readiness_poll_retains_descriptor_and_io_lease_until_poll_returns() {
        let (receiver, _) = receiver();
        let wake = Arc::new(ManagedWakePair::new().expect("create readiness wake"));
        let polling_socket = receiver.clone();
        let polling_wake = Arc::clone(&wake);
        let poller = thread::spawn(move || {
            let readiness = polling_socket
                .wait_until_readable_or_wake_control(polling_wake.receiver(), SOCKET_IO_TEST_WAIT)
                .expect("poll managed descriptor");
            let flags = readiness.flags();
            readiness.release();
            flags
        });
        let poll_deadline = Instant::now() + SOCKET_IO_TEST_WAIT;
        while !receiver.io_lane_active_for_test(SocketIoLane::Control) {
            assert!(
                Instant::now() < poll_deadline,
                "readiness wait did not acquire its production I/O lane"
            );
            thread::yield_now();
        }

        let transitioning = receiver.clone();
        let (transition_tx, transition_rx) = mpsc::channel();
        let transition = thread::spawn(move || {
            let result = transitioning
                .reserve_replacement()
                .and_then(|reservation| reservation.rollback());
            transition_tx
                .send(result)
                .expect("publish transition result");
        });
        assert!(
            matches!(
                transition_rx.recv_timeout(crate::test_timing::TEST_THREAD_COMPLETION_WAIT),
                Ok(Err(super::ManagedSocketError::TopologyBusy {
                    operation: super::AssociationOperation::Replace,
                    ..
                }))
            ),
            "control-plane replacement must return retryable contention instead of waiting on readiness"
        );
        assert!(
            !receiver.topology_transitioning_for_test(),
            "failed nonblocking replacement must reopen the topology gate"
        );

        wake.notify().expect("release readiness poll");
        assert_eq!(poller.join().expect("join readiness poll"), (false, true));
        transition.join().expect("join transition");
        receiver
            .reserve_replacement()
            .and_then(|reservation| reservation.rollback())
            .expect("retry replacement after readiness ownership drains");
    }

    #[test]
    #[doc = "pkthere-release|alpine-receive-boundary|RECEIVE-BOUNDARY-001|synthetic-boundary|pkthere|--bin|pkthere|pkthere-unit-test|linux-musl-certification|false|alpine-musl|native|net::managed_socket::receive::receive_tests::multi_worker_receive_boundary_covers_zero_capacity_reuse_and_mixed_syscalls|-"]
    fn multi_worker_receive_boundary_covers_zero_capacity_reuse_and_mixed_syscalls() {
        let (receiver, receiver_address) = receiver();
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind sender");
        let first_start = Arc::new(Barrier::new(RECEIVE_WORKERS + 1));
        let second_start = Arc::new(Barrier::new(RECEIVE_WORKERS + 1));
        let (result_tx, result_rx) = mpsc::channel();

        let workers = (0..RECEIVE_WORKERS)
            .map(|worker| {
                let receiver = receiver.clone();
                let first_start = Arc::clone(&first_start);
                let second_start = Arc::clone(&second_start);
                let result_tx = result_tx.clone();
                thread::spawn(move || {
                    let lane = match worker {
                        0 => SocketIoLane::Worker(0),
                        1 => SocketIoLane::Worker(1),
                        _ => SocketIoLane::Control,
                    };
                    let mut buffer = ReceiveBuffer::<32>::new();
                    let first_syscall = if worker % 2 == 0 {
                        ReceiveSyscall::Recv
                    } else {
                        ReceiveSyscall::RecvFrom
                    };
                    let second_syscall = if first_syscall == ReceiveSyscall::Recv {
                        ReceiveSyscall::RecvFrom
                    } else {
                        ReceiveSyscall::Recv
                    };

                    first_start.wait();
                    let first =
                        receive_before_deadline(&receiver, lane, first_syscall, &mut buffer);
                    result_tx
                        .send((1, worker, first.0, first.1))
                        .expect("publish first receive");

                    second_start.wait();
                    let second =
                        receive_before_deadline(&receiver, lane, second_syscall, &mut buffer);
                    result_tx
                        .send((2, worker, second.0, second.1))
                        .expect("publish second receive");
                })
            })
            .collect::<Vec<_>>();
        drop(result_tx);

        let first_payloads = [Vec::new(), vec![0xa5; 32], b"first-wave".to_vec()];
        for payload in &first_payloads {
            sender
                .send_to(payload, receiver_address)
                .expect("send first-wave datagram");
        }
        first_start.wait();
        let first_results = (0..RECEIVE_WORKERS)
            .map(|_| {
                result_rx
                    .recv_timeout(SOCKET_IO_TEST_WAIT)
                    .expect("receive first-wave worker result")
            })
            .collect::<Vec<_>>();

        let second_payloads = [b"a".to_vec(), b"short".to_vec(), b"after-capacity".to_vec()];
        for payload in &second_payloads {
            sender
                .send_to(payload, receiver_address)
                .expect("send second-wave datagram");
        }
        second_start.wait();
        let second_results = (0..RECEIVE_WORKERS)
            .map(|_| {
                result_rx
                    .recv_timeout(SOCKET_IO_TEST_WAIT)
                    .expect("receive second-wave worker result")
            })
            .collect::<Vec<_>>();

        for worker in workers {
            worker.join().expect("join receive worker");
        }
        assert_receive_wave(&first_results, &first_payloads, 1);
        assert_receive_wave(&second_results, &second_payloads, 2);
        for (wave, worker, _, source_present) in first_results.iter().chain(&second_results) {
            let expected_source = if *wave == 1 {
                worker % 2 == 1
            } else {
                worker % 2 == 0
            };
            assert_eq!(
                *source_present, expected_source,
                "worker {worker} wave {wave} exposed stale or missing source metadata"
            );
        }
    }

    fn assert_receive_wave(
        results: &[(usize, usize, Vec<u8>, bool)],
        expected_payloads: &[Vec<u8>],
        expected_wave: usize,
    ) {
        assert!(
            results.iter().all(|(wave, ..)| *wave == expected_wave),
            "received a result from the wrong wave"
        );
        let mut actual = results
            .iter()
            .map(|(_, _, payload, _)| payload.clone())
            .collect::<Vec<_>>();
        let mut expected = expected_payloads.to_vec();
        actual.sort();
        expected.sort();
        assert_eq!(actual, expected);
    }
}
