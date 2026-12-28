use super::{
    StableFlowTerminalV1, StableProtocolPhaseV1, StableProtocolReservationV1, StableSendV1,
};
#[cfg(not(test))]
use crate::authority::{control_send_emergency_failure_code, latch_emergency_failure_code};
use crate::cli::SupportedProtocol::ICMP;
use crate::control_plane::WorkerTxPoolControlProducerV1;
use crate::deferred_observability::{
    DiagnosticLevelV1::Error, DiagnosticReasonV1::Retry, publish_worker_reason,
};
use crate::flow_state::{PreparedReplyIdControlSendV1, ReplyIdControlSocketTerminalV1};
use crate::net::framing_shim::IcmpTunnelControl;
use crate::net::managed_socket::ManagedSendLeaseV1;
#[cfg(all(test, not(miri), not(loom)))]
use crate::net::payload::IcmpPayloadMeta;
use crate::net::payload::{PayloadEvent, outbound_control_payload_event};
use crate::net::sock_mgr::WorkerSocketBundleV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::worker_support::{
    PacketContext, StableForwardPermitV1, WorkerSendCapabilityV1, WorkerSendLeaseV1,
};
use std::io;

#[must_use]
struct PreparedControlSendReservationV1 {
    task: PreparedReplyIdControlSendV1,
}

impl StableProtocolReservationV1 for PreparedControlSendReservationV1 {
    type Protocol = Option<PreparedReplyIdControlSendV1>;
    type Error = std::convert::Infallible;

    fn acquire_protocol(self) -> Result<Self::Protocol, Self::Error> {
        Ok(Some(self.task))
    }
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct PreparedControlPayloadSendV1<'payload> {
    destination: &'payload socket2::SockAddr,
    policy: pkthere_socket_policy::v1::SocketSendPolicy,
    source_ip: Option<std::net::IpAddr>,
    icmp_header_id: u16,
    source_id: u16,
}

#[must_use = "the bound stable control send must execute exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundPreparedControlPayloadSendV1<'flow, 'socket, 'payload> {
    phase: std::mem::ManuallyDrop<
        Option<
            StableProtocolPhaseV1<
                StableForwardPermitV1<'flow>,
                ManagedSendLeaseV1<'socket>,
                Option<PreparedReplyIdControlSendV1>,
            >,
        >,
    >,
    send: std::mem::ManuallyDrop<Option<PreparedControlPayloadSendV1<'payload>>>,
    #[cfg(test)]
    retention_probe: Option<std::mem::ManuallyDrop<std::sync::Arc<()>>>,
}

#[must_use = "control payload terminal must account its socket result"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct PreparedControlPayloadTerminalV1 {
    control_sequence: u16,
    control: IcmpTunnelControl,
    socket: ReplyIdControlSocketTerminalV1,
}

impl<'flow, 'socket>
    StableProtocolPhaseV1<
        StableForwardPermitV1<'flow>,
        ManagedSendLeaseV1<'socket>,
        Option<PreparedReplyIdControlSendV1>,
    >
{
    fn bind_control_payload<'payload>(
        self,
        send: PreparedControlPayloadSendV1<'payload>,
    ) -> BoundPreparedControlPayloadSendV1<'flow, 'socket, 'payload> {
        BoundPreparedControlPayloadSendV1 {
            phase: std::mem::ManuallyDrop::new(Some(self)),
            send: std::mem::ManuallyDrop::new(Some(send)),
            #[cfg(test)]
            retention_probe: None,
        }
    }
}

impl BoundPreparedControlPayloadSendV1<'_, '_, '_> {
    fn execute(mut self) -> PreparedControlPayloadTerminalV1 {
        let phase = self.phase.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "bound control send lost its exact stable authority phase",
            )
        });
        let send = self.send.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound control send lost its exact prepared syscall")
        });
        let StableProtocolPhaseV1 {
            protocol: task,
            socket: send_lease,
            flow,
        } = phase;
        let task = task.unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("prepared control-send protocol lost its task")
        });
        let session_id = task.session_id();
        let control_sequence = task.sequence();
        let control = task.control();
        let outbound = outbound_control_payload_event(
            control,
            send.icmp_header_id,
            true,
            control_sequence,
            send.source_id,
            session_id,
        );
        let wire = outbound
            .prepare_wire(send.destination, send.policy, send.source_ip)
            .unwrap_or_else(|_| {
                fatal_invariant_or_shutdown_static(
                    "prepared control send could not encode immutable wire arguments",
                )
            });
        let slices = wire.slices();
        let socket = task.submit_regular(send_lease, slices.as_slice(), send.destination);
        StableFlowTerminalV1::finish(flow);
        PreparedControlPayloadTerminalV1 {
            control_sequence,
            control,
            socket,
        }
    }
}

#[cfg(all(test, not(loom), not(miri)))]
impl BoundPreparedControlPayloadSendV1<'static, 'static, 'static> {
    pub(crate) fn retained_only_for_allocation_test(probe: std::sync::Arc<()>) -> Self {
        Self {
            phase: std::mem::ManuallyDrop::new(None),
            send: std::mem::ManuallyDrop::new(None),
            retention_probe: Some(std::mem::ManuallyDrop::new(probe)),
        }
    }
}

impl Drop for BoundPreparedControlPayloadSendV1<'_, '_, '_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-worker-support-dispatch-retry-boundpreparedcontrolpayloadsend-drop|drop"]
    fn drop(&mut self) {
        let armed = self.phase.is_some() || self.send.is_some();
        #[cfg(test)]
        let armed = armed || self.retention_probe.is_some();
        if armed {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(22));
        }
    }
}

#[inline]
#[cfg(all(test, not(miri), not(loom)))]
pub(crate) fn explicit_reply_id_ack(icmp: &IcmpPayloadMeta) -> bool {
    icmp.acknowledges_reply_id() && !icmp.negotiates_reply_id()
}

#[inline]
#[cfg(all(test, not(miri), not(loom)))]
pub(crate) fn reflected_kernel_echo_negotiation_matches(
    icmp: &IcmpPayloadMeta,
    upstream_local_id: u16,
) -> bool {
    icmp.reply_id_negotiation().is_some_and(|negotiation| {
        negotiation.is_negotiate() && negotiation.reply_id() == upstream_local_id
    }) && icmp.flow_identity().remote_source_id() == upstream_local_id
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct UpstreamNegotiationSendTransactionV1<
    'context,
    'state,
    'stats,
    'handles,
    'send_capability,
    'control,
> {
    context: &'context mut PacketContext<'state, 'stats>,
    handles: &'handles WorkerSocketBundleV1,
    send_capability: &'send_capability mut WorkerSendCapabilityV1,
    tx_pool_control: &'control mut WorkerTxPoolControlProducerV1,
}

#[must_use]
pub(crate) enum PreparedNegotiationSendOutcomeV1 {
    Deferred,
    Completed {},
}

impl UpstreamNegotiationSendTransactionV1<'_, '_, '_, '_, '_, '_> {
    pub(crate) fn execute(self) -> io::Result<PreparedNegotiationSendOutcomeV1> {
        let Self {
            context,
            handles,
            send_capability,
            tx_pool_control,
        } = self;
        tx_pool_control
            .poll_control_send()
            .map_err(|_| negotiation_retry_error(10, io::ErrorKind::InvalidData.into()))?;
        let Some(task) = tx_pool_control.retained_send.take() else {
            return Ok(PreparedNegotiationSendOutcomeV1::Deferred);
        };
        let expected_ack_destination = send_capability
            .expected_upstream_ack_destination(handles)
            .map_err(|error| negotiation_retry_error(1, error))?;
        let flow_read = match context.flow_state.try_topology_read(context.flow_lane) {
            Ok(read) => read,
            Err(error) if !error.class().is_fatal() => {
                tx_pool_control.retained_send = Some(task);
                return Ok(PreparedNegotiationSendOutcomeV1::Deferred);
            }
            Err(_) => {
                return Err(negotiation_retry_error(
                    4,
                    io::Error::from(io::ErrorKind::InvalidData),
                ));
            }
        };
        let stable_permit = match StableForwardPermitV1::for_upstream_state(
            flow_read,
            context.flow_state,
            handles,
            true,
        ) {
            Ok(permit) => permit,
            Err(error) if !error.class().is_fatal() => {
                tx_pool_control.retained_send = Some(task);
                return Ok(PreparedNegotiationSendOutcomeV1::Deferred);
            }
            Err(_) => {
                return Err(negotiation_retry_error(
                    5,
                    io::Error::from(io::ErrorKind::InvalidData),
                ));
            }
        };
        context.flow_snapshot = Some(stable_permit.snapshot());
        let prepared_send = match send_capability.acquire_prepared_send() {
            Ok(send) => send,
            Err(error) => {
                stable_permit.release();
                return Err(negotiation_retry_error(6, error));
            }
        };
        let WorkerSendLeaseV1 {
            socket: send_lease,
            destination,
            source_ip: send_source_ip,
            icmp_header_id: published_icmp_header_id,
            icmp_source_id: published_icmp_source_id,
            ..
        } = prepared_send;
        if let Err(error) = stable_permit.validate(context.flow_state, handles) {
            send_lease.release();
            stable_permit.release();
            return Err(negotiation_retry_error(7, error));
        }
        if task
            .validate_expected_ack_destination(&expected_ack_destination)
            .is_err()
        {
            send_lease.release();
            stable_permit.release();
            drop(task);
            return Err(negotiation_retry_error(
                3,
                io::Error::from(io::ErrorKind::InvalidData),
            ));
        }
        let stable_socket = StableSendV1::new(stable_permit).acquire_socket(send_lease);
        let source_id = published_icmp_source_id;
        let terminal = stable_socket
            .reserve_protocol(PreparedControlSendReservationV1 { task })
            .unwrap_or_else(|never| match never {})
            .bind_control_payload(PreparedControlPayloadSendV1 {
                destination,
                policy: handles.route.upstream.policy.send_policy,
                source_ip: send_source_ip,
                icmp_header_id: published_icmp_header_id,
                source_id,
            })
            .execute();
        let control_event = PayloadEvent::session_control_v3(
            source_id,
            published_icmp_header_id,
            terminal.control_sequence,
            ICMP,
            terminal.control,
        );
        let send_completion = terminal
            .socket
            .bind_accounting(context, &control_event, destination)
            .terminalize();
        tx_pool_control
            .publish_send_completion(send_completion)
            .map_err(|_| negotiation_retry_error(9, io::Error::from(io::ErrorKind::BrokenPipe)))?;
        Ok(PreparedNegotiationSendOutcomeV1::Completed {})
    }
}

fn negotiation_retry_error(stage: u64, error: io::Error) -> io::Error {
    publish_worker_reason(Error, Retry, [stage, 0, 0, 0]).discard_observational();
    error
}

pub(crate) fn bind_upstream_negotiation_task<
    'context,
    'state,
    'stats,
    'handles,
    'send_capability,
    'control,
>(
    context: &'context mut PacketContext<'state, 'stats>,
    handles: &'handles WorkerSocketBundleV1,
    send_capability: &'send_capability mut WorkerSendCapabilityV1,
    tx_pool_control: &'control mut WorkerTxPoolControlProducerV1,
) -> UpstreamNegotiationSendTransactionV1<
    'context,
    'state,
    'stats,
    'handles,
    'send_capability,
    'control,
> {
    UpstreamNegotiationSendTransactionV1 {
        context,
        handles,
        send_capability,
        tx_pool_control,
    }
}
