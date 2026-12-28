#[cfg(test)]
use super::PacketStatsFrontierSourceV1;
#[cfg(test)]
use super::PacketStatsFrontierV1;
use super::{
    BoundBufferedPayloadReclaimV1, BoundBufferedPayloadRetireV1, BoundBufferedPayloadReturnV1,
    BufferedBytesV1, BufferedEvent, BufferedPayload, BufferedPayloadReceiveOwnerV1,
    PacketSendTransactionV1, PayloadEvent, StatsExcludedBufferedPayloadV1,
};
#[cfg(test)]
use crate::allocation_test_support::record_payload_copy;
use crate::diagnostics::PacketTraceId;
#[cfg(test)]
use crate::runtime_support::fatal_invariant_or_shutdown_static;
#[cfg(test)]
use crate::stats::StatsReceivedPacketV1;
use crate::stats::StatsRecorder;
use crate::worker_support::AdmittedPacketIdentityV1;
use crate::worker_support::PacketReceiver;
use crate::worker_support::ReceiveBufferLocalReturnsV1;
#[cfg(test)]
use crate::worker_support::ReceiveCadenceFinalityV1;
#[cfg(test)]
use std::sync::Arc;
use std::time::Instant;

impl BufferedPayload {
    /// Consumes packet storage, its receive-buffer owner, and the receive
    /// statistics frontier as one worker-local return transaction.
    pub(crate) fn bind_return_without_send<'worker>(
        self,
        stats: &'worker mut StatsRecorder,
        returns: &'worker mut ReceiveBufferLocalReturnsV1,
    ) -> BoundBufferedPayloadReturnV1<'worker> {
        BoundBufferedPayloadReturnV1 {
            payload: std::mem::ManuallyDrop::new(Some(self)),
            stats,
            returns,
            armed: true,
        }
    }

    /// Consumes packet storage, its receive-buffer owner, and the receive
    /// statistics frontier directly into the owning receiver pool.
    pub(crate) fn bind_reclaim_without_send<'worker>(
        self,
        stats: &'worker mut StatsRecorder,
        receiver: &'worker mut PacketReceiver,
    ) -> BoundBufferedPayloadReclaimV1<'worker> {
        BoundBufferedPayloadReclaimV1 {
            payload: std::mem::ManuallyDrop::new(Some(self)),
            stats,
            receiver,
            armed: true,
        }
    }

    /// Consumes packet storage, its receive-buffer owner, and the receive
    /// statistics frontier as one fatal retirement transaction.
    pub(crate) fn bind_retire_without_send(
        self,
        stats: &mut StatsRecorder,
    ) -> BoundBufferedPayloadRetireV1<'_> {
        BoundBufferedPayloadRetireV1 {
            payload: std::mem::ManuallyDrop::new(Some(self)),
            stats,
            armed: true,
        }
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn from_event(event: &PayloadEvent<'_>, trace: Option<PacketTraceId>) -> Self {
        Self::from_event_at(event, trace, Instant::now())
    }

    #[cfg(test)]
    pub(crate) fn from_event_with_stats_for_test(
        event: &PayloadEvent<'_>,
        trace: Option<PacketTraceId>,
        stats_received: StatsReceivedPacketV1,
    ) -> Self {
        let mut payload = Self::from_event_at(event, trace, stats_received.received_at());
        payload.test_stats_frontier = Some(stats_received.into_packet_stats_frontier());
        payload
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn from_event_at(
        event: &PayloadEvent<'_>,
        trace: Option<PacketTraceId>,
        received_at: Instant,
    ) -> Self {
        Self::from_event_at_with_identity_for_test(event, trace, received_at, None)
    }

    #[cfg(test)]
    pub(crate) fn from_event_at_with_identity_for_test(
        event: &PayloadEvent<'_>,
        trace: Option<PacketTraceId>,
        received_at: Instant,
        admitted_identity: Option<AdmittedPacketIdentityV1>,
    ) -> Self {
        let event = match event {
            PayloadEvent::UserPayload {
                dst_proto,
                bytes,
                icmp,
            } => {
                #[cfg(any(test, feature = "authority-audit"))]
                record_payload_copy();
                BufferedEvent::UserPayload {
                    dst_proto: *dst_proto,
                    bytes: BufferedBytesV1::Shared(Arc::from(*bytes)),
                    icmp: *icmp,
                }
            }
            PayloadEvent::CadencePacket { icmp } => BufferedEvent::Cadence { icmp: *icmp },
            PayloadEvent::SessionControl { .. } => fatal_invariant_or_shutdown_static(
                "session-control frame reached payload buffering",
            ),
        };
        Self {
            received_at,
            event,
            trace,
            admitted_identity,
            cadence_finality: None,
            test_stats_frontier: Some(
                StatsReceivedPacketV1::for_test(received_at).into_packet_stats_frontier(),
            ),
        }
    }

    pub(crate) fn from_receive_owner(owner: BufferedPayloadReceiveOwnerV1) -> Self {
        match owner {
            BufferedPayloadReceiveOwnerV1::UserPayload {
                dst_proto,
                bytes,
                icmp,
                trace,
                received_at,
                admitted_identity,
            } => Self {
                received_at,
                event: BufferedEvent::UserPayload {
                    dst_proto,
                    bytes: BufferedBytesV1::Received(std::mem::ManuallyDrop::into_inner(bytes)),
                    icmp,
                },
                trace,
                admitted_identity: Some(admitted_identity),
                cadence_finality: None,
                #[cfg(test)]
                test_stats_frontier: None,
            },
            BufferedPayloadReceiveOwnerV1::Cadence {
                icmp,
                trace,
                received_at,
                admitted_identity,
                finality,
            } => Self {
                received_at,
                event: BufferedEvent::Cadence { icmp },
                trace,
                admitted_identity: Some(admitted_identity),
                cadence_finality: Some(std::mem::ManuallyDrop::into_inner(finality)),
                #[cfg(test)]
                test_stats_frontier: None,
            },
        }
    }

    pub(crate) const fn admitted_identity(&self) -> Option<AdmittedPacketIdentityV1> {
        self.admitted_identity
    }

    pub(crate) fn rebind_after_worker_publication(&mut self, identity: AdmittedPacketIdentityV1) {
        self.admitted_identity = Some(identity);
    }

    #[inline]
    pub(crate) fn as_event(&self) -> PayloadEvent<'_> {
        self.event.as_event()
    }

    pub(super) fn has_stats_frontier(&self) -> bool {
        match &self.event {
            BufferedEvent::UserPayload {
                bytes: BufferedBytesV1::Received(bytes),
                ..
            } => bytes.has_stats_frontier(),
            #[cfg(test)]
            BufferedEvent::UserPayload {
                bytes: BufferedBytesV1::Shared(_),
                ..
            } => self.test_stats_frontier.is_some(),
            BufferedEvent::Cadence { .. } => {
                self.cadence_finality.is_some()
                    || cfg!(test) && {
                        #[cfg(test)]
                        {
                            self.test_stats_frontier.is_some()
                        }
                        #[cfg(not(test))]
                        {
                            false
                        }
                    }
            }
        }
    }

    pub(super) fn exclude_packet_stats(
        mut self,
        stats: &mut StatsRecorder,
    ) -> StatsExcludedBufferedPayloadV1 {
        match &mut self.event {
            BufferedEvent::UserPayload {
                bytes: BufferedBytesV1::Received(bytes),
                ..
            } => {
                if let Some(frontier) = bytes.stats_frontier.take() {
                    frontier.terminalize(stats);
                }
            }
            #[cfg(test)]
            BufferedEvent::UserPayload {
                bytes: BufferedBytesV1::Shared(_),
                ..
            } => {
                if let Some(frontier) = self.test_stats_frontier.take() {
                    frontier.terminalize(stats);
                }
            }
            BufferedEvent::Cadence { .. } => {
                if let Some(finality) = self.cadence_finality.take() {
                    finality.bind_exclusion(stats).terminalize();
                }
                #[cfg(test)]
                if let Some(frontier) = self.test_stats_frontier.take() {
                    frontier.terminalize(stats);
                }
            }
        }
        StatsExcludedBufferedPayloadV1 {
            payload: std::mem::ManuallyDrop::new(Some(self)),
        }
    }

    #[cfg(test)]
    pub(super) fn has_tracked_stats_frontier(&self) -> bool {
        match &self.event {
            BufferedEvent::UserPayload {
                bytes: BufferedBytesV1::Received(bytes),
                ..
            } => bytes.has_tracked_stats_frontier(),
            BufferedEvent::UserPayload {
                bytes: BufferedBytesV1::Shared(_),
                ..
            } => self
                .test_stats_frontier
                .as_ref()
                .is_some_and(PacketStatsFrontierV1::is_tracked_for_test),
            BufferedEvent::Cadence { .. } => {
                self.cadence_finality
                    .as_ref()
                    .is_some_and(ReceiveCadenceFinalityV1::is_tracked)
                    || self
                        .test_stats_frontier
                        .as_ref()
                        .is_some_and(PacketStatsFrontierV1::is_tracked_for_test)
            }
        }
    }

    pub(crate) fn into_send_transaction(self) -> PacketSendTransactionV1<Self> {
        PacketSendTransactionV1::from_owner(self)
    }

    #[inline]
    #[cfg(test)]
    pub(crate) fn payload_len(&self) -> usize {
        match &self.event {
            BufferedEvent::UserPayload { bytes, .. } => bytes.as_slice().len(),
            BufferedEvent::Cadence { .. } => 0,
        }
    }

    #[inline]
    pub(crate) const fn trace(&self) -> Option<PacketTraceId> {
        self.trace
    }

    #[inline]
    pub(crate) const fn received_at(&self) -> Instant {
        self.received_at
    }

    #[cfg(test)]
    pub(crate) fn storage_identity(&self) -> (*const u8, usize) {
        match &self.event {
            BufferedEvent::UserPayload { bytes, .. } => {
                (bytes.as_slice().as_ptr(), bytes.as_slice().len())
            }
            BufferedEvent::Cadence { .. } => (std::ptr::null(), 0),
        }
    }
}
