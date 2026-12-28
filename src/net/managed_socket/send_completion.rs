use super::{
    AssociationStale, DEST_ADDR_REQUIRED, ManagedPacketBackendCompletionV1, ManagedSendFailureV1,
    ManagedSendLeaseV1, ManagedSendPath, ManagedSendResult, PreparedManagedBackendSendV1,
    PublishedAssociationMode,
};
use socket2::SockAddr;
use std::io::{self, IoSlice};
use std::mem::ManuallyDrop;

#[cfg(all(test, not(miri)))]
use super::{AssociationState, ManagedSocket, test_support};

impl ManagedPacketBackendCompletionV1 {
    pub(in crate::net) fn from_pre_backend_io_failure(error: io::Error) -> Self {
        let observed_at = std::time::Instant::now();
        Self {
            result: Err(ManagedSendFailureV1::Io(error)),
            attempted_at: observed_at,
            completed_at: observed_at,
        }
    }

    pub(crate) fn result(&self) -> &Result<ManagedSendResult, ManagedSendFailureV1> {
        &self.result
    }

    pub(crate) const fn attempted_at(&self) -> std::time::Instant {
        self.attempted_at
    }

    pub(crate) const fn completed_at(&self) -> std::time::Instant {
        self.completed_at
    }

    #[cfg(test)]
    pub(crate) fn modeled_for_packet(
        result: Result<ManagedSendResult, ManagedSendFailureV1>,
        attempted_at: std::time::Instant,
        completed_at: std::time::Instant,
    ) -> Self {
        Self {
            result,
            attempted_at,
            completed_at,
        }
    }
}

impl<'socket> ManagedSendLeaseV1<'socket> {
    pub(crate) fn release(self) {
        self.authority.release();
    }

    pub(crate) fn send_packet(
        &self,
        buffers: &[IoSlice<'_>],
        destination: &SockAddr,
    ) -> Result<ManagedSendResult, ManagedSendFailureV1> {
        self.send_packet_observed(buffers, destination).1
    }

    /// Observes one exact backend attempt while retaining the socket lease for
    /// the bound protocol transaction that must terminalize next.
    pub(crate) fn observe_packet_backend(
        &self,
        buffers: &[IoSlice<'_>],
        destination: &SockAddr,
    ) -> ManagedPacketBackendCompletionV1 {
        let fallback_attempted_at = std::time::Instant::now();
        let (attempted_at, result) = self.send_packet_observed(buffers, destination);
        ManagedPacketBackendCompletionV1 {
            result,
            attempted_at: attempted_at.unwrap_or(fallback_attempted_at),
            completed_at: std::time::Instant::now(),
        }
    }

    pub(crate) fn bind_packet_backend<'buffers, 'wire>(
        self,
        buffers: &'buffers [IoSlice<'wire>],
        destination: &'buffers SockAddr,
    ) -> PreparedManagedBackendSendV1<'socket, 'buffers, 'wire> {
        PreparedManagedBackendSendV1 {
            lease: ManuallyDrop::new(Some(self)),
            buffers,
            destination,
        }
    }

    pub(crate) fn bind_control_backend<'buffers, 'wire>(
        self,
        buffers: &'buffers [IoSlice<'wire>],
        destination: &'buffers SockAddr,
    ) -> PreparedManagedBackendSendV1<'socket, 'buffers, 'wire> {
        self.bind_packet_backend(buffers, destination)
    }

    fn send_packet_observed(
        &self,
        buffers: &[IoSlice<'_>],
        destination: &SockAddr,
    ) -> (
        Option<std::time::Instant>,
        Result<ManagedSendResult, ManagedSendFailureV1>,
    ) {
        self.send_packet_observed_in_mode(self.authority.published.mode(), buffers, destination)
    }

    fn send_packet_observed_in_mode(
        &self,
        mode: PublishedAssociationMode,
        buffers: &[IoSlice<'_>],
        destination: &SockAddr,
    ) -> (
        Option<std::time::Instant>,
        Result<ManagedSendResult, ManagedSendFailureV1>,
    ) {
        match mode {
            PublishedAssociationMode::Connected => {
                let backend = &self.authority.active_io().inner().backend;
                let descriptor = self.authority.descriptor();
                let entered_at = std::time::Instant::now();
                let result = backend
                    .send_connected(descriptor, buffers)
                    .map(|length| ManagedSendResult {
                    length,
                    path: ManagedSendPath::Connected,
                })
                .map_err(|error| {
                    let switch_to_send_to = self
                        .authority
                        .active_io()
                        .inner()
                        .resolved_policy
                        .is_some_and(|policy| {
                            policy
                                .resolve_serving_send_error_v1(
                                    pkthere_socket_policy::v1::ServingSendErrorStageV1::ConnectedSend,
                                    &error,
                                )
                                .disposition
                                == pkthere_socket_policy::v1::ServingSendErrorDispositionV1::SwitchToDisconnectedSendTo
                        });
                    if switch_to_send_to || (cfg!(test) && error.raw_os_error() == Some(DEST_ADDR_REQUIRED)) {
                        ManagedSendFailureV1::AssociationStale(AssociationStale::new(
                            self.authority.epoch(),
                        ))
                    } else {
                        ManagedSendFailureV1::Io(error)
                    }
                });
                (Some(entered_at), result)
            }
            PublishedAssociationMode::Unconnected => {
                let backend = &self.authority.active_io().inner().backend;
                let descriptor = self.authority.descriptor();
                let entered_at = std::time::Instant::now();
                let result = backend
                    .send_unconnected(descriptor, buffers, destination)
                    .map(|length| ManagedSendResult {
                        length,
                        path: ManagedSendPath::Unconnected,
                    })
                    .map_err(ManagedSendFailureV1::Io);
                (Some(entered_at), result)
            }
            PublishedAssociationMode::Poisoned => (
                None,
                Err(ManagedSendFailureV1::Io(io::Error::from(
                    io::ErrorKind::Other,
                ))),
            ),
            PublishedAssociationMode::Retired => (
                None,
                Err(ManagedSendFailureV1::Io(io::Error::from(
                    io::ErrorKind::BrokenPipe,
                ))),
            ),
            PublishedAssociationMode::Transitioning => (
                None,
                Err(ManagedSendFailureV1::Io(io::Error::from(
                    io::ErrorKind::WouldBlock,
                ))),
            ),
        }
    }
}
#[cfg(all(test, not(miri)))]
mod send_tests {
    use super::{AssociationState, ManagedSendPath, ManagedSocket};
    use crate::authority::OperationId::SocketSend;
    use crate::authority::operation_count_for_test;
    use crate::net::managed_socket::send_completion::test_support::ProductionIoTestExt;
    use crate::test_timing::SOCKET_IO_TEST_WAIT;
    use pkthere_socket_policy::v1::PeerVerification;
    use socket2::{SockAddr, Socket};
    use std::io::IoSlice;
    use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
    #[test]
    fn connected_send_uses_the_tracked_association_without_destination_selection() {
        let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind receiver");
        receiver
            .set_read_timeout(Some(SOCKET_IO_TEST_WAIT))
            .expect("set receiver timeout");
        let peer = receiver.local_addr().expect("receiver address");
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind sender");
        let sender_local = sender.local_addr().expect("sender address");
        let sender = ManagedSocket::from_unconnected(
            Socket::from(sender),
            PeerVerification::RequirePeerAddr,
            sender_local,
        )
        .expect("wrap sender");
        sender.connect_unconnected(peer).expect("connect sender");
        let send_operations = operation_count_for_test(SocketSend);

        let result = sender
            .send_packet(
                &[IoSlice::new(b"connected-send")],
                &SockAddr::from(SocketAddr::from((Ipv4Addr::LOCALHOST, 9))),
            )
            .expect("send through tracked peer");
        assert_eq!(
            crate::authority::operation_count_for_test(crate::authority::OperationId::SocketSend),
            send_operations + 1,
            "one kernel send must enter exactly one audited operation scope",
        );
        assert_eq!(result.path, ManagedSendPath::Connected);
        assert_eq!(result.length, b"connected-send".len());
        assert!(matches!(
            sender.association(),
            AssociationState::Connected {
                peer: connected_peer,
                ..
            } if connected_peer == peer
        ));
        let mut bytes = [0u8; 32];
        let length = receiver.recv(&mut bytes).expect("receive connected send");
        assert_eq!(&bytes[..length], b"connected-send");
    }

    #[test]
    fn unconnected_send_preserves_zero_length_datagrams() {
        let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind receiver");
        receiver
            .set_read_timeout(Some(SOCKET_IO_TEST_WAIT))
            .expect("set receiver timeout");
        let receiver_address = receiver.local_addr().expect("receiver address");
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind sender");
        let sender_local = sender.local_addr().expect("sender address");
        let sender = ManagedSocket::from_unconnected(
            Socket::from(sender),
            PeerVerification::RequirePeerAddr,
            sender_local,
        )
        .expect("wrap sender");
        let send_operations = operation_count_for_test(SocketSend);

        let result = sender
            .send_packet(&[IoSlice::new(&[])], &SockAddr::from(receiver_address))
            .expect("send zero-length datagram");
        assert_eq!(
            crate::authority::operation_count_for_test(crate::authority::OperationId::SocketSend),
            send_operations + 1,
            "one kernel send-to must enter exactly one audited operation scope",
        );
        assert_eq!(result.path, ManagedSendPath::Unconnected);
        assert_eq!(result.length, 0);
        let mut byte = [0u8; 1];
        assert_eq!(receiver.recv(&mut byte).expect("receive datagram"), 0);
    }
}
