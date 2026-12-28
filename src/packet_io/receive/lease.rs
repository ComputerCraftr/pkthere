use super::ReceiveBufferOwnerV1;
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::WorkerAuditPhase::{
    PacketProcessing, PayloadPromotion, RetainedPayloadConstruction, ReturnCapabilityAcquisition,
};
#[cfg(any(test, feature = "authority-audit"))]
use crate::authority::record_worker_phase;
use crate::net::managed_socket::ManagedReadinessV1;
use crate::net::packet_transaction::receive::finality::ReceiveStatsFinalityV1;
use crate::net::packet_transaction::receive::finality::ReceivedBufferObservationV1;
use crate::net::packet_transaction::receive_retirement::latch_receive_transport_failure_v1;
use crate::net::packet_transaction::receive_return::ReceiveBufferPoolV1;
use crate::net::payload::PacketStatsFrontierSourceV1;
use crate::net::payload::ReceiveBackedStorageV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::stats::StatsReceiveReservationV1;
use crate::stats::StatsRecorder;
use std::io;
use std::mem::ManuallyDrop;

#[must_use = "a bound receive syscall must execute exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct BoundReceiveSyscallV1<'socket, 'pool, 'stats> {
    readiness: Option<ManuallyDrop<ManagedReadinessV1<'socket>>>,
    storage: Option<ManuallyDrop<ReceiveBufferLeaseV1<'pool>>>,
    stats: &'stats mut StatsRecorder,
    reservation: Option<ManuallyDrop<StatsReceiveReservationV1>>,
    syscall: pkthere_socket_policy::v1::ReceiveSyscall,
    oversize: pkthere_socket_policy::v1::ReceiveOversizePolicyV1,
}

#[must_use = "receive syscall outcome must be classified"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) enum ReceiveSyscallOutcomeV1<'pool> {
    Received(ReceivedBufferObservationV1<'pool>),
    Unavailable,
    SocketFailure(io::Error),
    StatsFailure,
}

#[must_use = "receive-buffer lease ownership must be returned or transferred exactly once"]
pub(crate) struct ReceiveBufferLeaseV1<'pool> {
    owner: Option<ManuallyDrop<ReceiveBufferOwnerV1>>,
    pool: &'pool mut ReceiveBufferPoolV1,
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ReceiveBufferReturnV1 {
    Returned,
    Corrupted,
}

impl<'pool> ReceiveBufferLeaseV1<'pool> {
    pub(super) fn new(
        mut owner: ReceiveBufferOwnerV1,
        pool: &'pool mut ReceiveBufferPoolV1,
    ) -> io::Result<ReceiveBufferLeaseV1<'pool>> {
        if let Err(error) = owner.begin_receive() {
            owner.retire_terminal();
            return Err(error);
        }
        Ok(ReceiveBufferLeaseV1 {
            owner: Some(ManuallyDrop::new(owner)),
            pool,
        })
    }

    pub(super) fn bind_syscall<'socket, 'stats>(
        self,
        readiness: ManagedReadinessV1<'socket>,
        stats: &'stats mut StatsRecorder,
        syscall: pkthere_socket_policy::v1::ReceiveSyscall,
        oversize: pkthere_socket_policy::v1::ReceiveOversizePolicyV1,
    ) -> BoundReceiveSyscallV1<'socket, 'pool, 'stats> {
        let reservation = stats.reserve_receive();
        BoundReceiveSyscallV1 {
            readiness: Some(ManuallyDrop::new(readiness)),
            storage: Some(ManuallyDrop::new(self)),
            stats,
            reservation: Some(ManuallyDrop::new(reservation)),
            syscall,
            oversize,
        }
    }

    pub(super) fn bytes(&self, length: usize) -> &[u8] {
        self.owner
            .as_ref()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("receive-buffer lease lost its readable storage")
            })
            .buffer()
            .initialized_prefix(length)
            .unwrap_or_else(|_| {
                fatal_invariant_or_shutdown_static(
                    "receive-buffer lease exposed an invalid initialized prefix",
                )
            })
    }

    pub(super) fn into_receive_backed(
        mut self,
        bytes: std::ops::Range<usize>,
    ) -> Result<ReceiveBackedStorageV1, (io::Error, Self)> {
        #[cfg(any(test, feature = "authority-audit"))]
        record_worker_phase(PayloadPromotion);
        if let Err(error) = self
            .owner
            .as_ref()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("receive-buffer transfer lost its owned storage")
            })
            .buffer()
            .initialized_prefix(bytes.end)
        {
            return Err((error, self));
        }
        let owner = self.owner.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("receive-buffer transfer lost its owned storage")
        });
        let owner = ManuallyDrop::into_inner(owner);
        #[cfg(any(test, feature = "authority-audit"))]
        record_worker_phase(ReturnCapabilityAcquisition);
        #[cfg(any(test, feature = "authority-audit"))]
        record_worker_phase(RetainedPayloadConstruction);
        let result = ReceiveBackedStorageV1::new(owner, bytes).unwrap_or_else(|_| {
            fatal_invariant_or_shutdown_static(
                "validated receive-buffer range failed payload transfer",
            )
        });
        #[cfg(any(test, feature = "authority-audit"))]
        record_worker_phase(PacketProcessing);
        Ok(result)
    }

    pub(super) fn return_to_pool(mut self) -> ReceiveBufferReturnV1 {
        let owner = self.owner.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("receive-buffer return lost its owned storage")
        });
        let mut owner = ManuallyDrop::into_inner(owner);
        if owner.return_local().is_err() {
            return ReceiveBufferReturnV1::Corrupted;
        }
        match self.pool.push_local(owner) {
            Ok(()) => ReceiveBufferReturnV1::Returned,
            Err(_) => ReceiveBufferReturnV1::Corrupted,
        }
    }
}

impl<'pool> BoundReceiveSyscallV1<'_, 'pool, '_> {
    #[doc = "pkthere-allocation-owner|allocation-hot-worker-support-receive-boundreceivesyscall-execute|hot"]
    pub(super) fn execute(mut self) -> ReceiveSyscallOutcomeV1<'pool> {
        let readiness = ManuallyDrop::into_inner(self.readiness.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound receive syscall lost readiness authority")
        }));
        let mut storage = ManuallyDrop::into_inner(self.storage.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound receive syscall lost physical storage")
        }));
        let reservation = ManuallyDrop::into_inner(self.reservation.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound receive syscall lost its stats reservation")
        }));
        let buffer = storage
            .owner
            .as_mut()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "bound receive syscall lost its receive-buffer owner",
                )
            })
            .buffer_mut();
        let observed = readiness
            .bind_receive(buffer, self.syscall, self.oversize)
            .execute();
        match observed {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                self.stats.spurious_readiness();
                self.stats.cancel_receive(reservation);
                return_receive_buffer_v1(storage);
                ReceiveSyscallOutcomeV1::Unavailable
            }
            Err(error) => {
                self.stats.cancel_receive(reservation);
                return_receive_buffer_v1(storage);
                ReceiveSyscallOutcomeV1::SocketFailure(error)
            }
            Ok(None) => {
                self.stats.cancel_receive(reservation);
                return_receive_buffer_v1(storage);
                ReceiveSyscallOutcomeV1::Unavailable
            }
            Ok(Some(observed)) => match self
                .stats
                .receive_succeeded(reservation, observed.received_at())
            {
                Ok(received) => ReceiveSyscallOutcomeV1::Received(ReceivedBufferObservationV1 {
                    finality: ReceiveStatsFinalityV1 {
                        storage: Some(ManuallyDrop::new(storage)),
                        stats_frontier: ManuallyDrop::new(Some(
                            PacketStatsFrontierSourceV1::into_packet_stats_frontier(received),
                        )),
                        armed: true,
                    },
                    observation: observed,
                }),
                Err(_) => {
                    return_receive_buffer_v1(storage);
                    ReceiveSyscallOutcomeV1::StatsFailure
                }
            },
        }
    }
}

impl Drop for BoundReceiveSyscallV1<'_, '_, '_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-worker-support-receive-boundreceivesyscall-drop|drop"]
    fn drop(&mut self) {
        if self.readiness.is_some() || self.storage.is_some() || self.reservation.is_some() {
            latch_receive_transport_failure_v1(6);
        }
    }
}

impl Drop for ReceiveBufferLeaseV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-worker-support-receive-lease-receivebufferlease-drop|drop"]
    fn drop(&mut self) {
        if self.owner.is_some() {
            latch_receive_transport_failure_v1(6);
        }
    }
}

pub(super) fn return_receive_buffer_v1(buffer: ReceiveBufferLeaseV1<'_>) {
    if buffer.return_to_pool() == ReceiveBufferReturnV1::Corrupted {
        latch_receive_transport_failure_v1(6);
    }
}
