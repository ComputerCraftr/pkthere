use super::BoundStableSendExecutionV1;
use super::ClosedStableSendTransactionV1;
use super::StableFlowTerminalV1;
use super::StableProtocolPhaseV1;
use super::StableSendOperation;
use crate::flow_state::WorkerFlowSharedV1;
use crate::net::icmp_sequence::CompletedDeferredPeerControlV1;
use crate::net::icmp_sequence::RekeyRequired;
use crate::net::icmp_sequence::WorkerIcmpSequenceCapabilityV1;
use crate::net::managed_socket::ManagedPacketBackendCompletionV1;
use crate::net::managed_socket::ManagedSendLeaseV1;
use crate::net::managed_socket::realtime_send::ManagedRealtimeSubmissionOutcomeV1;
use crate::net::payload::BoundPreparedDataProtocolV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::worker_support::AcquiredRelayTransportPublicationV1;
use crate::worker_support::PipelineStage::AfterSend;
use crate::worker_support::PipelineStage::BeforeSend;
use crate::worker_support::StableForwardPermitV1;
use crate::worker_support::pipeline_checkpoint as checkpoint;
use std::time::{Duration, Instant};
pub(crate) struct UpstreamDataPayloadSend<'payload> {
    pub(in crate::net::flow_state::send_transaction_core) destination: &'payload socket2::SockAddr,
    pub(in crate::net::flow_state::send_transaction_core) policy:
        pkthere_socket_policy::v1::SocketSendPolicy,
    pub(in crate::net::flow_state::send_transaction_core) source_ip: Option<std::net::IpAddr>,
    pub(in crate::net::flow_state::send_transaction_core) audit_stable_pipeline: bool,
}

impl StableSendOperation for UpstreamDataPayloadSend<'_> {}

#[must_use = "data-send outcome must resolve socket, protocol, and timing finality"]
pub(crate) struct UpstreamDataPayloadSendOutputV1 {
    pub(in crate::net::flow_state::send_transaction_core) backend: ManagedPacketBackendCompletionV1,
    pub(in crate::net::flow_state::send_transaction_core) deferred:
        Result<Option<CompletedDeferredPeerControlV1>, RekeyRequired>,
    pub(in crate::net::flow_state::send_transaction_core) submission:
        Option<ManagedRealtimeSubmissionOutcomeV1>,
}

impl UpstreamDataPayloadSend<'_> {
    pub(crate) fn new(
        destination: &socket2::SockAddr,
        policy: pkthere_socket_policy::v1::SocketSendPolicy,
        source_ip: Option<std::net::IpAddr>,
        audit_stable_pipeline: bool,
    ) -> UpstreamDataPayloadSend<'_> {
        UpstreamDataPayloadSend {
            destination,
            policy,
            source_ip,
            audit_stable_pipeline,
        }
    }

    fn execute_ordinary<Flow: StableFlowTerminalV1>(
        mut bound: BoundStableSendExecutionV1<
            Self,
            Flow,
            ManagedSendLeaseV1<'_>,
            BoundPreparedDataProtocolV1<'_, '_>,
        >,
    ) -> UpstreamDataPayloadSendOutputV1 {
        let transaction = bound.transaction.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound stable send lost its operation")
        });
        let flow = bound.flow.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound stable send lost its flow authority")
        });
        let send_lease = bound.socket.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound stable send lost its socket authority")
        });
        let protocol = bound.protocol.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound stable send lost its protocol authority")
        });
        let (backend, deferred) = protocol
            .bind_backend(
                send_lease,
                transaction.destination,
                transaction.policy,
                transaction.source_ip,
            )
            .execute();
        if transaction.audit_stable_pipeline {
            checkpoint(true, AfterSend);
        }
        StableFlowTerminalV1::finish(flow);
        UpstreamDataPayloadSendOutputV1 {
            backend,
            deferred,
            submission: None,
        }
    }
}

impl<'payload, 'capability, Flow: StableFlowTerminalV1>
    ClosedStableSendTransactionV1<
        Flow,
        ManagedSendLeaseV1<'_>,
        BoundPreparedDataProtocolV1<'payload, 'capability>,
    > for UpstreamDataPayloadSend<'_>
{
    type Output = UpstreamDataPayloadSendOutputV1;

    fn execute_bound(
        bound: BoundStableSendExecutionV1<
            Self,
            Flow,
            ManagedSendLeaseV1<'_>,
            BoundPreparedDataProtocolV1<'payload, 'capability>,
        >,
    ) -> Self::Output {
        if bound
            .transaction
            .as_ref()
            .is_some_and(|transaction| transaction.audit_stable_pipeline)
        {
            checkpoint(true, BeforeSend);
        }
        Self::execute_ordinary(bound)
    }
}

impl<'flow, 'socket, 'event, 'capability>
    StableProtocolPhaseV1<
        StableForwardPermitV1<'flow>,
        ManagedSendLeaseV1<'socket>,
        crate::net::payload::PreparedDataProtocolV1<'event, 'capability>,
    >
{
    pub(crate) fn bind_packet_relay_reply(
        self,
        flow_state: &'capability WorkerFlowSharedV1,
        client_sequence: &WorkerIcmpSequenceCapabilityV1,
        transport_publication: AcquiredRelayTransportPublicationV1,
        received_at: Instant,
        freshness: Duration,
    ) -> std::io::Result<
        StableProtocolPhaseV1<
            StableForwardPermitV1<'flow>,
            ManagedSendLeaseV1<'socket>,
            BoundPreparedDataProtocolV1<'event, 'capability>,
        >,
    > {
        let Self {
            protocol,
            socket,
            flow,
        } = self;
        match protocol.bind_packet_relay_reply(
            flow_state,
            client_sequence,
            transport_publication,
            received_at,
            freshness,
        ) {
            Ok(protocol) => Ok(StableProtocolPhaseV1 {
                protocol,
                socket,
                flow,
            }),
            Err(error) => {
                socket.release();
                flow.release();
                Err(error)
            }
        }
    }
}

impl<'flow, 'socket, 'event, 'capability>
    StableProtocolPhaseV1<
        StableForwardPermitV1<'flow>,
        ManagedSendLeaseV1<'socket>,
        BoundPreparedDataProtocolV1<'event, 'capability>,
    >
{
    /// Release all serving authority while retaining the already-bound relay,
    /// sequence, and immutable framing obligations as one protocol owner.
    pub(crate) fn retain_prepared(
        self,
        destination: &socket2::SockAddr,
        policy: pkthere_socket_policy::v1::SocketSendPolicy,
        source_ip: Option<std::net::IpAddr>,
    ) -> std::io::Result<crate::net::payload::RetainedPreparedDataProtocolV1<'capability>> {
        let Self {
            protocol,
            socket,
            flow,
        } = self;
        let retained = protocol.retain_prepared(destination, policy, source_ip);
        socket.release();
        flow.release();
        retained
    }
}
