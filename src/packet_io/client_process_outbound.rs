#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::WorkerAuditPhase::{
    HandshakePayloadInspection, HandshakePayloadOwnership, HandshakePreparation,
};
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::record_worker_phase;
use crate::cli::RuntimeConfig;
use crate::control_plane::PendingIcmpDatagramV1;
use crate::control_plane::TxRolloverRequestV1;
use crate::control_plane::WorkerTxPoolControlProducerV1;
use crate::endpoint::LogicalEndpoint;
use crate::flow_state::PendingIcmpClientLock;
use crate::net::framing_shim::ReplyIdNegotiation;
use crate::net::icmp_sequence::RekeyRequired;
use crate::net::packet_transaction::PacketDisposition::DropHandshakePending as PacketDispositionDropHandshakePending;
use crate::net::packet_transaction::ReceiveBufferLocalReturnsV1;
use crate::net::packet_transaction::UserPayloadRoute::BufferFirstHandshakePayload;
use crate::net::packet_transaction::UserPayloadRoute::DropHandshakePending as UserPayloadRouteDropHandshakePending;
use crate::net::packet_transaction::client::ClientWorkerContext;
use crate::net::packet_transaction::client_dispatch::record_sync_buffer_update;
use crate::net::packet_transaction::client_dispatch::{
    CLIENT_TO_UPSTREAM, ManagerError, PacketContext, PacketTraceId,
};
use crate::net::packet_transaction::client_loop::TxRolloverWorkerBeginV1::Published;
use crate::net::packet_transaction::client_loop::TxRolloverWorkerBeginV1::Rejected;
use crate::net::packet_transaction::client_process::ClientPacketProcessor;
use crate::net::packet_transaction::log_packet_disposition;
use crate::net::packet_transaction::receive::ReceivedAdmittedPacketV1;
use crate::net::packet_transaction::record_user_payload_route;
use crate::net::packet_transaction::sync_buffer::WorkerSyncPayloadFinalityV1;
use crate::net::packet_transaction::sync_buffer::store_owned_sync_payload;
use crate::net::payload::BufferedPayload;
use crate::net::payload::ControlPacketProxyV1;
use crate::net::sock_mgr::WorkerSocketBundleV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::stats::StatsRecorder;

impl<'a, 'context> ClientPacketProcessor<'a, 'context> {
    pub(super) fn handle_outbound_handshake(
        &mut self,
        payload: BufferedPayload,
        trace: PacketTraceId,
        negotiation: ReplyIdNegotiation,
    ) -> Result<(), ManagerError> {
        self.release_stable_authority();
        begin_outbound_handshake_with_worker_packet(
            self.context,
            OutboundHandshakeResourcesV1 {
                tx_pool_control: self.tx_pool_control,
                pending: self.sync_payload,
                returns: self.receive_returns,
                handles: self.handles,
            },
            payload,
            trace,
            negotiation,
        )
    }
}

pub(super) struct OutboundHandshakeResourcesV1<'resource> {
    pub(super) tx_pool_control: &'resource mut WorkerTxPoolControlProducerV1,
    pub(super) pending: &'resource mut PendingIcmpDatagramV1,
    pub(super) returns: &'resource mut ReceiveBufferLocalReturnsV1,
    pub(super) handles: &'resource WorkerSocketBundleV1,
}

pub(super) fn retain_packet_and_build_control_proxy(
    pending: &mut PendingIcmpDatagramV1,
    returns: &mut ReceiveBufferLocalReturnsV1,
    handles: &WorkerSocketBundleV1,
    payload: BufferedPayload,
    trace: PacketTraceId,
    stats: &mut StatsRecorder,
    cfg: &RuntimeConfig,
) -> Result<ControlPacketProxyV1, ManagerError> {
    let received_at = payload.received_at();
    let proxy = match build_control_proxy(handles, Some(trace), received_at) {
        Ok(proxy) => proxy,
        Err(error) => {
            if payload
                .bind_return_without_send(stats, returns)
                .terminalize()
                .is_err()
            {
                // Proxy construction is the causal failure. A simultaneous
                // receive-owner return failure is retained as secondary stats
                // evidence and must never replace that original cause.
                stats.invariant_failure(CLIENT_TO_UPSTREAM);
            }
            return Err(error);
        }
    };
    let (update, terminal) = store_owned_sync_payload(pending, payload, trace);
    if let Some(terminal) = terminal {
        WorkerSyncPayloadFinalityV1::for_local_returns(returns, stats)
            .bind(terminal)
            .terminalize()
            .map_err(|error| ManagerError::io("return replaced handshake packet", error))?;
    }
    record_sync_buffer_update(cfg, update);
    Ok(proxy)
}

pub(crate) fn retain_recovery_packet_and_build_control_proxy(
    pending: &mut PendingIcmpDatagramV1,
    returns: &mut ReceiveBufferLocalReturnsV1,
    handles: &WorkerSocketBundleV1,
    payload: BufferedPayload,
    trace: PacketTraceId,
    stats: &mut StatsRecorder,
    cfg: &RuntimeConfig,
) -> Result<ControlPacketProxyV1, ManagerError> {
    retain_packet_and_build_control_proxy(pending, returns, handles, payload, trace, stats, cfg)
}

pub(super) fn build_control_proxy(
    handles: &WorkerSocketBundleV1,
    trace: Option<PacketTraceId>,
    received_at: std::time::Instant,
) -> Result<ControlPacketProxyV1, ManagerError> {
    try_build_control_proxy(handles, trace, received_at).ok_or_else(|| {
        ManagerError::io(
            "build handshake control proxy",
            std::io::Error::from(std::io::ErrorKind::InvalidInput),
        )
    })
}

pub(super) fn try_build_control_proxy(
    handles: &WorkerSocketBundleV1,
    trace: Option<PacketTraceId>,
    received_at: std::time::Instant,
) -> Option<ControlPacketProxyV1> {
    handles
        .route
        .listener
        .listener_flow
        .outbound_destination()
        .map(LogicalEndpoint::id)
        .map(|_| ControlPacketProxyV1::from_received_packet(trace, received_at))
}

pub(super) fn begin_outbound_handshake_with_worker_packet(
    context: &mut ClientWorkerContext,
    resources: OutboundHandshakeResourcesV1<'_>,
    payload: BufferedPayload,
    trace: PacketTraceId,
    negotiation: ReplyIdNegotiation,
) -> Result<(), ManagerError> {
    let OutboundHandshakeResourcesV1 {
        tx_pool_control,
        pending,
        returns,
        handles,
    } = resources;
    #[cfg(any(test, feature = "authority-audit"))]
    record_worker_phase(HandshakePreparation);
    #[cfg(any(test, feature = "authority-audit"))]
    record_worker_phase(HandshakePayloadInspection);
    #[cfg(any(test, feature = "authority-audit"))]
    record_worker_phase(HandshakePayloadOwnership);
    let received_at = payload.received_at();
    let proxy = match build_control_proxy(handles, Some(trace), received_at) {
        Ok(proxy) => proxy,
        Err(error) => {
            if payload
                .bind_return_without_send(context.stats, returns)
                .terminalize()
                .is_err()
            {
                // Keep the failed proxy construction as the causal terminal;
                // receive-owner return failure is correlated secondary
                // evidence only.
                context.stats.invariant_failure(CLIENT_TO_UPSTREAM);
            }
            return Err(error);
        }
    };
    let receipt = tx_pool_control.publish_handshake_start(proxy, negotiation);
    let route = if receipt.was_published() {
        let (update, terminal) = store_owned_sync_payload(pending, payload, trace);
        if let Some(terminal) = terminal {
            WorkerSyncPayloadFinalityV1::for_local_returns(returns, context.stats)
                .bind(terminal)
                .terminalize()
                .map_err(|error| ManagerError::io("return replaced handshake packet", error))?;
        }
        record_sync_buffer_update(context.cfg, update);
        BufferFirstHandshakePayload
    } else {
        let rejected = receipt.into_rejected().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "rejected handshake publication lost its packet owner",
            )
        });
        rejected.finish();
        payload
            .bind_return_without_send(context.stats, returns)
            .terminalize()
            .map_err(|error| ManagerError::io("return rejected handshake packet", error))?;
        log_packet_disposition(context.cfg, trace, PacketDispositionDropHandshakePending);
        UserPayloadRouteDropHandshakePending
    };
    record_user_payload_route(
        &mut PacketContext::new(
            context.worker_id,
            context.t_start,
            received_at,
            context.cfg,
            context.stats,
            context.flow_state,
        ),
        route,
    );
    Ok(())
}

impl<'a, 'context> ClientPacketProcessor<'a, 'context> {
    pub(super) fn handle_outbound_rekey(
        &mut self,
        packet: ReceivedAdmittedPacketV1<'_, '_>,
        trace: PacketTraceId,
        rekey: RekeyRequired,
    ) -> Result<(), ManagerError> {
        self.release_stable_authority();
        let exhaustion = self
            .upstream_sequence_capability
            .own_tx_exhaustion_for_control(rekey)
            .map_err(|_| {
                ManagerError::io(
                    "bind ICMP rollover exhaustion",
                    std::io::ErrorKind::WouldBlock.into(),
                )
            })?;
        let expected_ack_destination = self
            .send_capability
            .expected_upstream_ack_destination(self.handles)
            .map_err(|error| ManagerError::io("resolve ICMP rekey ACK destination", error))?;
        let payload = packet
            .into_buffered_payload(self.context.stats)
            .map_err(|error| ManagerError::io("transfer ICMP rollover payload", error))?;
        let proxy = retain_packet_and_build_control_proxy(
            self.sync_payload,
            self.receive_returns,
            self.handles,
            payload,
            trace,
            self.context.stats,
            self.context.cfg,
        )?;
        let request = TxRolloverRequestV1::new(exhaustion, expected_ack_destination, proxy);
        let transition = self.tx_rollover.take().ok_or_else(|| {
            ManagerError::io(
                "publish ICMP rollover",
                std::io::ErrorKind::NotConnected.into(),
            )
        })?;
        match transition.begin(request) {
            Published(transition) | Rejected(transition) => {
                *self.tx_rollover = Some(transition);
            }
        }
        Ok(())
    }

    pub(super) fn accept_unlocked_negotiation(
        &mut self,
        admitted: &mut ReceivedAdmittedPacketV1,
        candidate: PendingIcmpClientLock,
        trace: PacketTraceId,
    ) {
        if admitted
            .publish_rx_candidate_observation(candidate, &mut *self.context, self.rx_control, trace)
            .is_err()
        {
            self.context.stats.invariant_failure(CLIENT_TO_UPSTREAM);
        }
    }
}
