#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::receiver_claim_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::stats_emergency_failure_code;
use crate::cli::SupportedProtocol;
use crate::control_plane::WorkerSyncPayloadPermitV1;
use crate::diagnostics::PacketTraceId;
use crate::net::framing_shim::{IcmpTunnelControl, SessionId};
use crate::net::session::BoundPacketSendTransactionV1;
use crate::net::session::PacketSendFinalityV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::stats::StatsReceivedPacketV1;
use crate::stats::StatsRecorder;
use crate::worker_support::AdmittedPacketIdentityV1;
use crate::worker_support::PacketContext;
use crate::worker_support::PacketReceiver;
use crate::worker_support::ReceiveBufferLocalReturnsV1;
use crate::worker_support::ReceiveBufferOwnerV1;
use crate::worker_support::ReceiveCadenceFinalityV1;
use crate::worker_support::ReceivedAdmittedPacketV1;
use crate::worker_support::ReceivedWirePacket;
use std::io;
use std::ops::Range;
#[cfg(test)]
use std::sync::Arc;
use std::time::Instant;

mod classification;

pub(crate) use crate::net::packet_transaction::{OwnedIcmpFrameV1, RetainedPreparedDataProtocolV1};

pub(crate) use classification::{
    classify_c2u_data_or_cadence_event, classify_c2u_session_control_event, classify_u2c_event,
    reply_id_negotiation_for_c2u, reply_id_negotiation_for_u2c_listener_reply,
};

pub(crate) use crate::net::packet_transaction::{
    BoundPreparedDataProtocolV1, OutboundPayloadEvent, PreparedControlPayloadBackendV1,
    PreparedDataProtocolV1, PreparedOutboundPayloadEvent, PreparedReplyProtocolV1,
    outbound_control_payload_event, prepare_outbound_data_event, prepare_outbound_payload_event,
};
#[cfg(test)]
pub(crate) use crate::net::packet_transaction::{
    build_test_icmp_echo_packet, build_test_ipv4_icmp_packet,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AdmittedIcmpIdentity {
    remote_source_id: u16,
    local_destination_id: u16,
}

impl AdmittedIcmpIdentity {
    pub(crate) const fn new(remote_source_id: u16, local_destination_id: u16) -> Option<Self> {
        if remote_source_id == 0 || local_destination_id == 0 {
            return None;
        }
        Some(Self {
            remote_source_id,
            local_destination_id,
        })
    }

    pub(crate) const fn remote_source_id(self) -> u16 {
        self.remote_source_id
    }

    pub(crate) const fn local_destination_id(self) -> u16 {
        self.local_destination_id
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum U2cDecision {
    ForwardPayload,
    ForwardSessionControl,
    ConsumeSessionControl,
    ConsumeCadence,
}

impl U2cDecision {
    #[inline]
    pub(crate) const fn should_send(self) -> bool {
        matches!(self, Self::ForwardPayload | Self::ForwardSessionControl)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum C2uSessionControlDecision {
    Forward,
    ReplyLocally,
    Consume,
}

mod event;
pub(crate) use event::PayloadEvent;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct IcmpPayloadMeta {
    flow_identity: AdmittedIcmpIdentity,
    seq: u16,
    session_id: SessionId,
    control: IcmpControlMeta,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IcmpControlMeta {
    None,
    Control(IcmpTunnelControl),
}

mod icmp_meta;

pub(crate) struct BufferedPayload {
    received_at: Instant,
    event: BufferedEvent,
    trace: Option<PacketTraceId>,
    admitted_identity: Option<AdmittedPacketIdentityV1>,
    cadence_finality: Option<ReceiveCadenceFinalityV1>,
    #[cfg(test)]
    test_stats_frontier: Option<PacketStatsFrontierV1>,
}

#[must_use = "bound buffered return finality must terminalize exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundBufferedPayloadReturnV1<'worker> {
    payload: std::mem::ManuallyDrop<Option<BufferedPayload>>,
    stats: &'worker mut StatsRecorder,
    returns: &'worker mut ReceiveBufferLocalReturnsV1,
    armed: bool,
}

#[must_use = "bound buffered reclaim finality must terminalize exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundBufferedPayloadReclaimV1<'worker> {
    payload: std::mem::ManuallyDrop<Option<BufferedPayload>>,
    stats: &'worker mut StatsRecorder,
    receiver: &'worker mut PacketReceiver,
    armed: bool,
}

#[must_use = "bound buffered retirement finality must terminalize exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundBufferedPayloadRetireV1<'stats> {
    payload: std::mem::ManuallyDrop<Option<BufferedPayload>>,
    stats: &'stats mut StatsRecorder,
    armed: bool,
}

/// Complete receive owner; storage and stats terminalize together.
#[must_use = "the complete received-packet owner must become a buffered payload"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) enum BufferedPayloadReceiveOwnerV1 {
    UserPayload {
        dst_proto: SupportedProtocol,
        bytes: std::mem::ManuallyDrop<ReceiveBackedPayloadV1>,
        icmp: Option<IcmpPayloadMeta>,
        trace: Option<PacketTraceId>,
        received_at: Instant,
        admitted_identity: AdmittedPacketIdentityV1,
    },
    Cadence {
        icmp: IcmpPayloadMeta,
        trace: Option<PacketTraceId>,
        received_at: Instant,
        admitted_identity: AdmittedPacketIdentityV1,
        finality: std::mem::ManuallyDrop<ReceiveCadenceFinalityV1>,
    },
}

#[must_use = "packet send transaction must be terminalized"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct PacketSendTransactionV1<Owner: PacketSendOwnerV1> {
    owner: std::mem::ManuallyDrop<Option<Owner>>,
}

mod packet_send_owner_seal {
    pub trait Sealed {}
}

pub(crate) trait PacketSendOwnerV1: packet_send_owner_seal::Sealed + Sized {
    fn packet_event(&self) -> PayloadEvent<'_>;
    fn into_packet_stats_obligation(self) -> PacketStatsObligationV1<Self>;
    fn restore_packet_stats_frontier(self, frontier: PacketStatsFrontierV1) -> Self;
}

#[must_use = "packet receive frontier must remain bound to its exact packet owner"]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
pub(crate) struct PacketStatsFrontierV1 {
    received: std::mem::ManuallyDrop<Option<StatsReceivedPacketV1>>,
    send_finality: std::mem::ManuallyDrop<Option<PacketSendFinalityV1>>,
}

impl PacketStatsFrontierV1 {
    #[cfg(test)]
    pub(crate) fn untracked_for_test() -> Self {
        Self {
            received: std::mem::ManuallyDrop::new(None),
            send_finality: std::mem::ManuallyDrop::new(None),
        }
    }

    pub(crate) fn record_backend_attempt(&mut self, finality: PacketSendFinalityV1) {
        let replace = match (self.send_finality.as_ref(), finality.is_forwarded()) {
            (Some(existing), _) if existing.is_forwarded() => false,
            (_, true) | (None, false) => true,
            (Some(_), false) => false,
        };
        if replace {
            *self.send_finality = Some(finality);
        }
    }

    pub(crate) fn terminalize(mut self, stats: &mut StatsRecorder) {
        if let Some(received) = self.received.take() {
            if let Some(finality) = self.send_finality.take() {
                received.bind_send_completion(stats, finality).terminalize();
            } else {
                received.bind_exclusion(stats).terminalize();
            }
        } else {
            if let Some(finality) = self.send_finality.take() {
                drop(finality);
            }
        }
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(crate) fn has_received_for_test(&self) -> bool {
        self.received.is_some()
    }

    #[cfg(test)]
    pub(crate) fn is_tracked_for_test(&self) -> bool {
        matches!(
            self.received.as_ref(),
            Some(crate::stats::StatsReceivedPacketV1::Tracked(_))
        )
    }
}

pub(crate) trait PacketStatsFrontierSourceV1: Sized {
    fn into_packet_stats_frontier(self) -> PacketStatsFrontierV1;
}

impl PacketStatsFrontierSourceV1 for StatsReceivedPacketV1 {
    fn into_packet_stats_frontier(self) -> PacketStatsFrontierV1 {
        PacketStatsFrontierV1 {
            received: std::mem::ManuallyDrop::new(Some(self)),
            send_finality: std::mem::ManuallyDrop::new(None),
        }
    }
}

#[must_use = "packet stats obligation must bind and terminalize its exact owner"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct PacketStatsObligationV1<Owner> {
    owner: std::mem::ManuallyDrop<Option<Owner>>,
    frontier: std::mem::ManuallyDrop<Option<PacketStatsFrontierV1>>,
}

#[must_use = "bound packet stats obligation must terminalize its exact owner"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundPacketStatsObligationV1<Owner> {
    obligation: std::mem::ManuallyDrop<Option<PacketStatsObligationV1<Owner>>>,
    finality: std::mem::ManuallyDrop<Option<PacketSendFinalityV1>>,
}

impl<Owner> PacketStatsObligationV1<Owner> {
    pub(crate) fn bind(owner: Owner, frontier: PacketStatsFrontierV1) -> Self {
        Self {
            owner: std::mem::ManuallyDrop::new(Some(owner)),
            frontier: std::mem::ManuallyDrop::new(Some(frontier)),
        }
    }
}

impl<Owner: PacketSendOwnerV1> BoundPacketStatsObligationV1<Owner> {
    pub(crate) fn bind(
        obligation: PacketStatsObligationV1<Owner>,
        finality: PacketSendFinalityV1,
    ) -> Self {
        Self {
            obligation: std::mem::ManuallyDrop::new(Some(obligation)),
            finality: std::mem::ManuallyDrop::new(Some(finality)),
        }
    }

    pub(crate) fn terminalize(mut self) -> StatsCompletedPacketOwnerV1<Owner> {
        let mut obligation = self.obligation.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "bound packet stats obligation lost its exact transaction",
            )
        });
        let owner = obligation.owner.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "packet stats obligation lost its exact packet owner",
            )
        });
        let frontier = obligation.frontier.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "packet stats obligation lost its exact receive frontier",
            )
        });
        let finality = self.finality.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "bound packet stats obligation lost backend finality",
            )
        });
        let mut frontier = frontier;
        frontier.record_backend_attempt(finality);
        StatsCompletedPacketOwnerV1::new(owner.restore_packet_stats_frontier(frontier))
    }
}

#[must_use = "stats-completed packet owner must remain bound to send finality"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct StatsCompletedPacketOwnerV1<Owner> {
    owner: std::mem::ManuallyDrop<Option<Owner>>,
}

#[must_use = "stats-excluded buffered owner must complete storage finality"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct StatsExcludedBufferedPayloadV1 {
    payload: std::mem::ManuallyDrop<Option<BufferedPayload>>,
}

impl<Owner> StatsCompletedPacketOwnerV1<Owner> {
    fn new(owner: Owner) -> Self {
        Self {
            owner: std::mem::ManuallyDrop::new(Some(owner)),
        }
    }

    /// A controlled completed initial state for owner-retention models. This
    /// fixture is not evidence that the stats completion operation executed.
    #[cfg(test)]
    pub(crate) fn completed_initial_state_for_test(owner: Owner) -> Self {
        Self::new(owner)
    }

    pub(crate) fn into_owner(mut self) -> Owner {
        self.owner.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("stats-completed packet owner was already consumed")
        })
    }
}

impl<Owner: PacketSendOwnerV1> PacketSendTransactionV1<Owner> {
    pub(crate) fn from_owner(owner: Owner) -> Self {
        Self {
            owner: std::mem::ManuallyDrop::new(Some(owner)),
        }
    }

    pub(crate) fn event(&self) -> PayloadEvent<'_> {
        self.owner
            .as_ref()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("packet send transaction lost its exact owner")
            })
            .packet_event()
    }

    pub(crate) fn defer(mut self) -> Owner {
        self.owner.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("packet send transaction was already consumed")
        })
    }

    pub(crate) fn bind_context<'state, 'stats>(
        self,
        context: PacketContext<'state, 'stats>,
    ) -> BoundPacketSendTransactionV1<'state, 'stats, Owner> {
        BoundPacketSendTransactionV1 {
            packet: std::mem::ManuallyDrop::new(Some(self)),
            context: std::mem::ManuallyDrop::new(Some(context)),
        }
    }

    pub(crate) fn into_stats_obligation(mut self) -> PacketStatsObligationV1<Owner> {
        self.owner
            .take()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "packet send transaction lost its owner before stats finality",
                )
            })
            .into_packet_stats_obligation()
    }
}

impl<Owner: PacketSendOwnerV1> Drop for PacketSendTransactionV1<Owner> {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-payload-packetsendtransaction-drop|drop"]
    fn drop(&mut self) {
        if self.owner.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(stats_emergency_failure_code(41));
        }
    }
}

impl<Owner> Drop for StatsCompletedPacketOwnerV1<Owner> {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-payload-statscompletedpacketowner-drop|drop"]
    fn drop(&mut self) {
        if self.owner.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(stats_emergency_failure_code(42));
        }
    }
}

impl Drop for PacketStatsFrontierV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-payload-packetstatsfrontier-drop|drop"]
    fn drop(&mut self) {
        if self.received.is_some() || self.send_finality.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(stats_emergency_failure_code(45));
        }
    }
}

impl<Owner> Drop for PacketStatsObligationV1<Owner> {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-payload-packetstatsobligation-drop|drop"]
    fn drop(&mut self) {
        if self.owner.is_some() || self.frontier.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(stats_emergency_failure_code(46));
        }
    }
}

impl<Owner> Drop for BoundPacketStatsObligationV1<Owner> {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-payload-boundpacketstatsobligation-drop|drop"]
    fn drop(&mut self) {
        if self.obligation.is_some() || self.finality.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(stats_emergency_failure_code(47));
        }
    }
}

/// Zero-byte evidence cannot transfer bytes, stats, or return capabilities.
#[derive(Debug)]
#[must_use]
pub(crate) struct ControlPacketProxyV1 {
    received_at: Instant,
    trace: Option<PacketTraceId>,
}

impl ControlPacketProxyV1 {
    pub(crate) fn from_received_packet(trace: Option<PacketTraceId>, received_at: Instant) -> Self {
        Self { received_at, trace }
    }

    pub(crate) const fn received_at(&self) -> Instant {
        self.received_at
    }

    pub(crate) const fn payload_len(&self) -> usize {
        0
    }

    pub(crate) const fn trace(&self) -> Option<PacketTraceId> {
        self.trace
    }

    pub(crate) fn finish(self) {
        drop(self);
    }

    #[cfg(test)]
    pub(crate) fn from_test_payload(payload: BufferedPayload, session_id: SessionId) -> Self {
        let received_at = payload.received_at();
        let trace = payload.trace();
        assert_eq!(
            payload
                .as_event()
                .icmp_meta()
                .map_or(session_id, |icmp| icmp.session_id()),
            session_id,
            "test control proxy session evidence must match its lifecycle owner"
        );
        assert!(
            !payload.has_tracked_stats_frontier(),
            "test control proxy cannot consume an armed stats frontier"
        );
        drop(payload);
        Self::from_received_packet(trace, received_at)
    }
}

impl std::fmt::Debug for BufferedPayload {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BufferedPayload")
            .field("received_at", &self.received_at)
            .field("event", &self.event)
            .field("trace", &self.trace)
            .field("admitted_identity", &self.admitted_identity)
            .field("stats_received", &self.has_stats_frontier())
            .finish()
    }
}

impl PartialEq for BufferedPayload {
    fn eq(&self, other: &Self) -> bool {
        self.received_at == other.received_at
            && self.event == other.event
            && self.trace == other.trace
            && self.admitted_identity == other.admitted_identity
    }
}

impl Eq for BufferedPayload {}

#[derive(Debug, PartialEq, Eq)]
enum BufferedEvent {
    UserPayload {
        dst_proto: SupportedProtocol,
        bytes: BufferedBytesV1,
        icmp: Option<IcmpPayloadMeta>,
    },
    Cadence {
        icmp: IcmpPayloadMeta,
    },
}

#[must_use = "receive-backed payload ownership must return its physical receive buffer"]
pub(crate) struct ReceiveBackedStorageV1 {
    owner: Option<std::mem::ManuallyDrop<ReceiveBufferOwnerV1>>,
    bytes: Range<usize>,
}

#[must_use = "receive-backed packet storage and stats frontier must remain bound"]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
pub(crate) struct ReceiveBackedPayloadV1 {
    pub(crate) storage: std::mem::ManuallyDrop<Option<ReceiveBackedStorageV1>>,
    pub(crate) stats_frontier: std::mem::ManuallyDrop<Option<PacketStatsFrontierV1>>,
}

enum BufferedBytesV1 {
    #[cfg(test)]
    Shared(Arc<[u8]>),
    Received(ReceiveBackedPayloadV1),
}

impl ReceiveBackedStorageV1 {
    pub(crate) fn new(owner: ReceiveBufferOwnerV1, bytes: Range<usize>) -> io::Result<Self> {
        if let Err(error) = owner.buffer().initialized_prefix(bytes.end) {
            owner.retire_terminal();
            return Err(error);
        }
        Ok(Self {
            owner: Some(std::mem::ManuallyDrop::new(owner)),
            bytes,
        })
    }

    fn bytes(&self) -> &[u8] {
        let owner = self.owner.as_ref().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("receive-backed payload lost its owned buffer")
        });
        &owner
            .buffer()
            .initialized_prefix(self.bytes.end)
            .unwrap_or_else(|_| {
                fatal_invariant_or_shutdown_static("receive-backed payload range became invalid")
            })[self.bytes.clone()]
    }
}

impl Drop for ReceiveBackedStorageV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-payload-receivebackedstorage-drop|drop"]
    fn drop(&mut self) {
        if self.owner.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(receiver_claim_emergency_failure_code(20));
        }
    }
}

impl ReceiveBackedPayloadV1 {
    #[cfg(test)]
    pub(crate) fn new(owner: ReceiveBufferOwnerV1, bytes: Range<usize>) -> io::Result<Self> {
        ReceiveBackedStorageV1::new(owner, bytes).map(|storage| Self {
            storage: std::mem::ManuallyDrop::new(Some(storage)),
            stats_frontier: std::mem::ManuallyDrop::new(Some(
                PacketStatsFrontierV1::untracked_for_test(),
            )),
        })
    }

    fn bytes(&self) -> &[u8] {
        self.storage
            .as_ref()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "receive-backed packet lost exact physical storage",
                )
            })
            .bytes()
    }

    fn has_stats_frontier(&self) -> bool {
        self.stats_frontier.is_some()
    }

    #[cfg(test)]
    fn has_tracked_stats_frontier(&self) -> bool {
        self.stats_frontier
            .as_ref()
            .is_some_and(PacketStatsFrontierV1::is_tracked_for_test)
    }
}

impl Drop for ReceiveBackedPayloadV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-payload-receivebackedpayload-drop|drop"]
    fn drop(&mut self) {
        if self.storage.is_some() || self.stats_frontier.is_some() {
            record_receive_backed_payload_abandonment_v1();
        }
    }
}

fn record_receive_backed_payload_abandonment_v1() {
    #[cfg(not(test))]
    latch_emergency_failure_code(receiver_claim_emergency_failure_code(24));
}

impl BufferedBytesV1 {
    fn as_slice(&self) -> &[u8] {
        match self {
            #[cfg(test)]
            Self::Shared(bytes) => bytes,
            Self::Received(bytes) => bytes.bytes(),
        }
    }
}

impl BufferedEvent {
    fn as_event(&self) -> PayloadEvent<'_> {
        match self {
            Self::UserPayload {
                dst_proto,
                bytes,
                icmp,
            } => PayloadEvent::UserPayload {
                dst_proto: *dst_proto,
                bytes: bytes.as_slice(),
                icmp: *icmp,
            },
            Self::Cadence { icmp } => PayloadEvent::CadencePacket { icmp: *icmp },
        }
    }
}

impl std::fmt::Debug for BufferedBytesV1 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_tuple("BufferedBytesV1")
            .field(&self.as_slice())
            .finish()
    }
}

impl PartialEq for BufferedBytesV1 {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for BufferedBytesV1 {}

mod buffered;

impl BoundBufferedPayloadReturnV1<'_> {
    pub(crate) fn terminalize(mut self) -> std::io::Result<()> {
        let payload = self.payload.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound buffered return lost packet ownership")
        });
        let mut excluded = payload.exclude_packet_stats(self.stats);
        let payload = excluded.payload.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("stats-excluded packet lost terminal storage owner")
        });
        if let BufferedEvent::UserPayload {
            bytes: BufferedBytesV1::Received(mut bytes),
            ..
        } = payload.event
        {
            let storage = bytes.storage.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "receive-backed packet lost terminal physical storage",
                )
            });
            let mut storage = storage;
            let owner = storage.owner.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "receive-backed storage lost terminal buffer owner",
                )
            });
            self.returns
                .return_terminal_payload_owner(std::mem::ManuallyDrop::into_inner(owner))?;
        }
        self.armed = false;
        Ok(())
    }
}

impl BoundBufferedPayloadReclaimV1<'_> {
    pub(crate) fn terminalize(mut self) -> std::io::Result<()> {
        let payload = self.payload.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound buffered reclaim lost packet ownership")
        });
        let mut excluded = payload.exclude_packet_stats(self.stats);
        let payload = excluded.payload.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("stats-excluded packet lost terminal storage owner")
        });
        if let BufferedEvent::UserPayload {
            bytes: BufferedBytesV1::Received(mut bytes),
            ..
        } = payload.event
        {
            let storage = bytes.storage.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "receive-backed packet lost terminal physical storage",
                )
            });
            let mut storage = storage;
            let owner = storage.owner.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "receive-backed storage lost terminal buffer owner",
                )
            });
            self.receiver
                .reclaim_terminal_receive_owner_v1(std::mem::ManuallyDrop::into_inner(owner))?;
        }
        self.armed = false;
        Ok(())
    }
}

impl BoundBufferedPayloadRetireV1<'_> {
    pub(crate) fn terminalize(mut self) {
        let payload = self.payload.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound buffered retirement lost packet ownership")
        });
        let mut excluded = payload.exclude_packet_stats(self.stats);
        let payload = excluded.payload.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("stats-excluded packet lost terminal storage owner")
        });
        if let BufferedEvent::UserPayload {
            bytes: BufferedBytesV1::Received(mut bytes),
            ..
        } = payload.event
        {
            let storage = bytes.storage.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "receive-backed packet lost terminal physical storage",
                )
            });
            let mut storage = storage;
            let owner = storage.owner.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "receive-backed storage lost terminal buffer owner",
                )
            });
            std::mem::ManuallyDrop::into_inner(owner).retire_terminal();
        }
        self.armed = false;
    }
}

impl Drop for StatsExcludedBufferedPayloadV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-payload-statsexcludedbufferedpayload-drop|drop"]
    fn drop(&mut self) {
        if self.payload.is_some() {
            record_bound_buffered_finality_abandonment_v1();
        }
    }
}

impl Drop for BoundBufferedPayloadReturnV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-payload-boundbufferedpayloadreturn-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            record_bound_buffered_finality_abandonment_v1();
        }
    }
}

impl Drop for BoundBufferedPayloadReclaimV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-payload-boundbufferedpayloadreclaim-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            record_bound_buffered_finality_abandonment_v1();
        }
    }
}

impl Drop for BoundBufferedPayloadRetireV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-payload-boundbufferedpayloadretire-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            record_bound_buffered_finality_abandonment_v1();
        }
    }
}

fn record_bound_buffered_finality_abandonment_v1() {
    #[cfg(not(test))]
    latch_emergency_failure_code(stats_emergency_failure_code(36));
}

impl PacketSendOwnerV1 for BufferedPayload {
    fn packet_event(&self) -> PayloadEvent<'_> {
        self.as_event()
    }

    fn into_packet_stats_obligation(mut self) -> PacketStatsObligationV1<Self> {
        let frontier = match &mut self.event {
            BufferedEvent::UserPayload {
                bytes: BufferedBytesV1::Received(bytes),
                ..
            } => bytes.stats_frontier.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "receive-backed packet lost its exact stats frontier",
                )
            }),
            #[cfg(test)]
            BufferedEvent::UserPayload {
                bytes: BufferedBytesV1::Shared(_),
                ..
            } => self
                .test_stats_frontier
                .take()
                .unwrap_or_else(PacketStatsFrontierV1::untracked_for_test),
            BufferedEvent::Cadence { .. } => {
                if let Some(cadence) = self.cadence_finality.take() {
                    cadence.into_packet_stats_frontier()
                } else {
                    #[cfg(test)]
                    {
                        self.test_stats_frontier
                            .take()
                            .unwrap_or_else(PacketStatsFrontierV1::untracked_for_test)
                    }
                    #[cfg(not(test))]
                    {
                        fatal_invariant_or_shutdown_static(
                            "cadence packet lost its exact stats frontier",
                        )
                    }
                }
            }
        };
        PacketStatsObligationV1::bind(self, frontier)
    }

    fn restore_packet_stats_frontier(mut self, frontier: PacketStatsFrontierV1) -> Self {
        match &mut self.event {
            BufferedEvent::UserPayload {
                bytes: BufferedBytesV1::Received(bytes),
                ..
            } => {
                if bytes.stats_frontier.replace(frontier).is_some() {
                    fatal_invariant_or_shutdown_static(
                        "receive-backed packet already retained a stats frontier",
                    );
                }
            }
            #[cfg(test)]
            BufferedEvent::UserPayload {
                bytes: BufferedBytesV1::Shared(_),
                ..
            } => {
                if self.test_stats_frontier.replace(frontier).is_some() {
                    fatal_invariant_or_shutdown_static(
                        "test packet already retained a stats frontier",
                    );
                }
            }
            BufferedEvent::Cadence { .. } => {
                if self.cadence_finality.is_some() {
                    fatal_invariant_or_shutdown_static(
                        "cadence packet already retained a stats frontier",
                    );
                }
                self.cadence_finality = Some(ReceiveCadenceFinalityV1::from_packet_stats_frontier(
                    frontier,
                ));
            }
        }
        self
    }
}

impl packet_send_owner_seal::Sealed for BufferedPayload {}
impl packet_send_owner_seal::Sealed for WorkerSyncPayloadPermitV1 {}
impl packet_send_owner_seal::Sealed for ReceivedWirePacket<'_, '_> {}
impl packet_send_owner_seal::Sealed for ReceivedAdmittedPacketV1<'_, '_> {}
#[cfg(test)]
impl packet_send_owner_seal::Sealed for test_packet_owner::BorrowedTestPacketOwnerV1<'_> {}

impl PacketSendOwnerV1 for WorkerSyncPayloadPermitV1 {
    fn packet_event(&self) -> PayloadEvent<'_> {
        self.payload().as_event()
    }

    fn into_packet_stats_obligation(mut self) -> PacketStatsObligationV1<Self> {
        let payload = self.payload.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "sync payload permit lost packet before atomic stats binding",
            )
        });
        let mut inner = payload.into_packet_stats_obligation();
        let payload = inner.owner.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("sync payload stats obligation lost its packet")
        });
        let frontier = inner.frontier.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "sync payload stats obligation lost its receive frontier",
            )
        });
        if self.payload.replace(payload).is_some() {
            fatal_invariant_or_shutdown_static(
                "sync payload permit duplicated packet during atomic stats binding",
            );
        }
        PacketStatsObligationV1::bind(self, frontier)
    }

    fn restore_packet_stats_frontier(mut self, frontier: PacketStatsFrontierV1) -> Self {
        let payload = self.payload.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "sync payload permit lost packet before atomic stats restoration",
            )
        });
        if self
            .payload
            .replace(payload.restore_packet_stats_frontier(frontier))
            .is_some()
        {
            fatal_invariant_or_shutdown_static(
                "sync payload permit duplicated packet during atomic stats restoration",
            );
        }
        self
    }
}

#[cfg(test)]
mod test_packet_owner;
#[cfg(test)]
pub(crate) use test_packet_owner::{
    BorrowedTestPacketOwnerV1, RetainedPacketStatsOwnerV1, bind_receive_backed_frontier_for_test,
};

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod finality_loom;
#[cfg(all(test, not(miri)))]
mod tests;
