use super::{
    BoundOutboundOrdinarySendV1, BoundOutboundRealtimeSendV1, OutboundDataSendCompletionV1,
    RekeyRequired, reservation,
};
use crate::net::icmp_sequence::CompletedDeferredPeerControlV1;
use crate::net::icmp_sequence::DataSendDispositionV1::Failed;
use crate::net::icmp_sequence::DataSendDispositionV1::Sent;
use crate::net::managed_socket::ManagedPacketBackendCompletionV1;
use crate::net::managed_socket::realtime_send::ManagedRealtimePrestageOutcomeV1::Prepared;
use crate::net::managed_socket::realtime_send::ManagedRealtimePrestageOutcomeV1::Rejected;
use crate::net::managed_socket::realtime_send::ManagedRealtimeSendV1;
use crate::net::managed_socket::realtime_send::ManagedRealtimeSubmissionOutcomeV1;

impl BoundOutboundOrdinarySendV1<'_, '_, '_, '_> {
    pub(crate) fn execute(
        self,
    ) -> (
        ManagedPacketBackendCompletionV1,
        Result<Option<CompletedDeferredPeerControlV1>, RekeyRequired>,
    ) {
        let Self {
            protocol,
            lease,
            destination,
            policy,
            source_ip,
            outbound,
        } = self;
        // SocketIo precedes ProtocolTransmit: retain the socket through the
        // syscall, terminalize the exact protocol completion, then release it.
        let completion = match outbound.prepare_wire(destination, policy, source_ip) {
            Ok(wire) => {
                let slices = wire.slices();
                lease.observe_packet_backend(slices.as_slice(), destination)
            }
            Err(error) => ManagedPacketBackendCompletionV1::from_pre_backend_io_failure(error),
        };
        let terminal = OutboundDataSendCompletionV1::from_backend(&completion);
        let deferred = reservation::BoundOutboundDataProtocolCompletionV1::bind(protocol, terminal)
            .terminalize();
        lease.release();
        (completion, deferred)
    }
}

impl BoundOutboundRealtimeSendV1<'_, '_, '_, '_, '_> {
    pub(crate) fn execute(
        self,
    ) -> (
        ManagedPacketBackendCompletionV1,
        Result<Option<CompletedDeferredPeerControlV1>, RekeyRequired>,
        ManagedRealtimeSubmissionOutcomeV1,
    ) {
        let socket = match self.lease.prestage_realtime_send(
            self.expected_worker_lane,
            self.expected_direction,
            self.buffers,
            self.destination,
        ) {
            Prepared { transaction, .. } => transaction.bind_schedule(self.schedule).submit(),
            Rejected { transaction, .. } => transaction.terminalize(),
        };
        let completion = OutboundDataSendCompletionV1::from_realtime_backend(&socket);
        let deferred =
            reservation::BoundOutboundDataProtocolCompletionV1::bind(self.protocol, completion)
                .terminalize();
        let (backend, submission) = socket.into_completion_and_submission_evidence();
        (backend, deferred, submission)
    }
}

impl OutboundDataSendCompletionV1 {
    fn from_backend(completion: &ManagedPacketBackendCompletionV1) -> Self {
        Self {
            disposition: if completion.result().is_ok() {
                Sent
            } else {
                Failed
            },
        }
    }

    fn from_realtime_backend(send: &ManagedRealtimeSendV1<'_>) -> Self {
        Self {
            disposition: if send.backend_result().is_ok() {
                Sent
            } else {
                Failed
            },
        }
    }
}
