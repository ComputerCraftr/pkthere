#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::stats_emergency_failure_code;
use crate::net::managed_socket::realtime_send::ManagedRealtimeDeferredV1;
use crate::net::payload::BoundPacketStatsObligationV1;
use crate::net::payload::PacketSendOwnerV1;
use crate::net::payload::PacketSendTransactionV1;
use crate::net::payload::StatsCompletedPacketOwnerV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::stats::ForwardedPacketStatsEvidenceV1;
use crate::worker_support::PacketBackendStatsEvidenceV1;
use crate::worker_support::PacketContext;
#[cfg(test)]
use std::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SendTraceKind {
    Forward,
    ReplySessionControl,
}

#[must_use = "actual send evidence must consume the packet-bound stats permit"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct PacketSendFinalityV1 {
    disposition: PacketSendStatsDispositionV1,
}

enum PacketSendStatsDispositionV1 {
    Forwarded(ForwardedPacketStatsEvidenceV1),
    NotForwarded,
}

impl PacketSendFinalityV1 {
    pub(crate) fn from_backend_evidence(evidence: PacketBackendStatsEvidenceV1) -> Self {
        let disposition = evidence.into_forwarded_stats().map_or(
            PacketSendStatsDispositionV1::NotForwarded,
            PacketSendStatsDispositionV1::Forwarded,
        );
        Self { disposition }
    }

    pub(crate) const fn is_forwarded(&self) -> bool {
        matches!(self.disposition, PacketSendStatsDispositionV1::Forwarded(_))
    }

    pub(crate) fn from_deferred_backend_evidence(evidence: ManagedRealtimeDeferredV1) -> Self {
        evidence.terminalize();
        Self {
            disposition: PacketSendStatsDispositionV1::NotForwarded,
        }
    }

    pub(crate) fn into_stats_evidence(self) -> Option<ForwardedPacketStatsEvidenceV1> {
        match self.disposition {
            PacketSendStatsDispositionV1::Forwarded(evidence) => Some(evidence),
            PacketSendStatsDispositionV1::NotForwarded => None,
        }
    }

    #[cfg(test)]
    pub(crate) const fn modeled_forwarded(
        c2u: bool,
        payload_len: u64,
        attempted_at: Instant,
        completed_at: Instant,
    ) -> Self {
        Self {
            disposition: PacketSendStatsDispositionV1::Forwarded(
                ForwardedPacketStatsEvidenceV1::modeled(
                    c2u,
                    payload_len,
                    attempted_at,
                    completed_at,
                ),
            ),
        }
    }
}

#[must_use = "bound packet transaction must be terminalized"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundPacketSendTransactionV1<'state, 'stats, Owner>
where
    Owner: PacketSendOwnerV1,
{
    pub(crate) packet: std::mem::ManuallyDrop<Option<PacketSendTransactionV1<Owner>>>,
    pub(crate) context: std::mem::ManuallyDrop<Option<PacketContext<'state, 'stats>>>,
}

impl<'state, 'stats, Owner> BoundPacketSendTransactionV1<'state, 'stats, Owner>
where
    Owner: PacketSendOwnerV1,
{
    pub(crate) fn complete_without_send(self) -> CompletedPacketWithoutSendV1<Owner> {
        CompletedPacketWithoutSendV1 {
            completed: self.complete_with_finality(PacketSendFinalityV1 {
                disposition: PacketSendStatsDispositionV1::NotForwarded,
            }),
        }
    }

    fn complete_with_finality(
        mut self,
        finality: PacketSendFinalityV1,
    ) -> CompletedPacketSendV1<Owner> {
        let packet = self.packet.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound packet send transaction lost its exact owner")
        });
        let _context = self.context.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "bound packet send transaction lost its stats context",
            )
        });
        let owner = BoundPacketStatsObligationV1::bind(packet.into_stats_obligation(), finality)
            .terminalize();
        CompletedPacketSendV1::from_stats_completion(owner)
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use crate::net::payload::PacketSendOwnerV1;
    use crate::net::payload::StatsCompletedPacketOwnerV1;

    pub(crate) fn complete_modeled<'state, 'stats, Owner>(
        bound: super::BoundPacketSendTransactionV1<'state, 'stats, Owner>,
        finality: super::PacketSendFinalityV1,
    ) -> super::CompletedPacketSendV1<Owner>
    where
        Owner: PacketSendOwnerV1,
    {
        bound.complete_with_finality(finality)
    }

    pub(crate) fn completed_without_send<Owner>(
        owner: Owner,
    ) -> super::CompletedPacketWithoutSendV1<Owner> {
        super::CompletedPacketWithoutSendV1 {
            completed: super::CompletedPacketSendV1::from_stats_completion(
                StatsCompletedPacketOwnerV1::completed_initial_state_for_test(owner),
            ),
        }
    }
}

#[must_use = "completed packet owner and outcome must be consumed together"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct CompletedPacketSendV1<Owner> {
    owner: std::mem::ManuallyDrop<Option<StatsCompletedPacketOwnerV1<Owner>>>,
}

#[must_use = "the exact no-send packet completion must enter its causal continuation"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct CompletedPacketWithoutSendV1<Owner> {
    completed: CompletedPacketSendV1<Owner>,
}

impl<Owner> CompletedPacketWithoutSendV1<Owner> {
    pub(crate) fn into_owner(self) -> Owner {
        self.completed.into_owner()
    }

    pub(crate) fn into_completed(self) -> CompletedPacketSendV1<Owner> {
        self.completed
    }
}

impl<Owner> CompletedPacketSendV1<Owner> {
    pub(crate) fn from_stats_completion(owner: StatsCompletedPacketOwnerV1<Owner>) -> Self {
        Self {
            owner: std::mem::ManuallyDrop::new(Some(owner)),
        }
    }

    pub(crate) fn into_owner(mut self) -> Owner {
        self.owner
            .take()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "completed packet send lost its stats-completed owner",
                )
            })
            .into_owner()
    }
}

impl<Owner: PacketSendOwnerV1> Drop for BoundPacketSendTransactionV1<'_, '_, Owner> {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-session-boundpacketsendtransaction-drop|drop"]
    fn drop(&mut self) {
        if self.packet.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(stats_emergency_failure_code(43));
        }
    }
}

impl<Owner> Drop for CompletedPacketSendV1<Owner> {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-session-completedpacketsend-drop|drop"]
    fn drop(&mut self) {
        if self.owner.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(stats_emergency_failure_code(44));
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HandledSendOutcome {
    Sent {
        retried_unconnected: bool,
        used_unconnected: bool,
    },
    Deferred,
    Failed,
}

#[cfg(test)]
mod tests;
