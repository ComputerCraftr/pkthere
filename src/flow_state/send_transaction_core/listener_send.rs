use super::{
    BoundStableSendExecutionV1, ClosedStableSendTransactionV1, StableFlowTerminalV1,
    StableProtocolPhaseV1, StableSendOperation,
};
use crate::net::managed_socket::{ManagedPacketBackendCompletionV1, ManagedSendLeaseV1};
use crate::net::payload::PreparedReplyProtocolV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::worker_support::{PipelineStage, UPSTREAM_TO_CLIENT, pipeline_checkpoint as checkpoint};
use pkthere_socket_policy::v1::SocketSendPolicy;
use socket2::SockAddr;
use std::net::IpAddr;

pub(crate) struct ListenerPreparedReplySend<'payload> {
    destination: &'payload SockAddr,
    policy: SocketSendPolicy,
    source_ip: Option<IpAddr>,
}
impl ListenerPreparedReplySend<'_> {
    pub(crate) const fn new(
        destination: &SockAddr,
        policy: SocketSendPolicy,
        source_ip: Option<IpAddr>,
    ) -> ListenerPreparedReplySend<'_> {
        ListenerPreparedReplySend {
            destination,
            policy,
            source_ip,
        }
    }
}
impl StableSendOperation for ListenerPreparedReplySend<'_> {}

impl<'payload, Flow: StableFlowTerminalV1>
    ClosedStableSendTransactionV1<Flow, ManagedSendLeaseV1<'_>, PreparedReplyProtocolV1<'payload>>
    for ListenerPreparedReplySend<'_>
{
    type Output = ManagedPacketBackendCompletionV1;
    fn execute_bound(
        mut bound: BoundStableSendExecutionV1<
            Self,
            Flow,
            ManagedSendLeaseV1<'_>,
            PreparedReplyProtocolV1<'payload>,
        >,
    ) -> Self::Output {
        let transaction = bound.transaction.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound listener send lost its operation")
        });
        let flow = bound.flow.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound listener send lost its flow authority")
        });
        let send_lease = bound.socket.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound listener send lost its socket authority")
        });
        let protocol = bound.protocol.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound listener send lost its protocol authority")
        });
        checkpoint(UPSTREAM_TO_CLIENT, PipelineStage::BeforeSend);
        let completion = protocol
            .bind_backend(
                send_lease,
                transaction.destination,
                transaction.policy,
                transaction.source_ip,
            )
            .execute();
        StableFlowTerminalV1::finish(flow);
        checkpoint(UPSTREAM_TO_CLIENT, PipelineStage::AfterSend);
        completion
    }
}

impl<'payload, Flow: StableFlowTerminalV1>
    StableProtocolPhaseV1<Flow, ManagedSendLeaseV1<'_>, PreparedReplyProtocolV1<'payload>>
{
    /// The only public listener terminal selects the closed production syscall operation.
    pub(crate) fn send_reply(
        self,
        send: ListenerPreparedReplySend<'_>,
    ) -> ManagedPacketBackendCompletionV1 {
        self.perform(send)
    }
}
