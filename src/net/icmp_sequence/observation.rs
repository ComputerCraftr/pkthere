//! Read-only ICMP sequence observations for stats and diagnostics.

#[cfg(test)]
use super::SessionId;
use super::{IcmpSequenceRxArenaV1, IcmpSequenceTxArenaV1, SequenceRejectionCounters};
use std::sync::atomic::Ordering;

/// Read-only atomic observation surface for stats and diagnostics. It owns no
/// lifecycle state and cannot allocate, retire, activate, or rebind sessions.
#[must_use]
pub(crate) struct IcmpSequenceObservationV1 {
    tx: std::sync::Arc<IcmpSequenceTxArenaV1>,
    rx: std::sync::Arc<IcmpSequenceRxArenaV1>,
}

impl IcmpSequenceObservationV1 {
    pub(super) fn new(
        tx: std::sync::Arc<IcmpSequenceTxArenaV1>,
        rx: std::sync::Arc<IcmpSequenceRxArenaV1>,
    ) -> Self {
        Self { tx, rx }
    }

    pub(crate) fn identity(&self) -> u64 {
        self.tx.authority_id
    }

    #[cfg(all(test, loom))]
    pub(crate) fn generation_for_test(&self) -> u64 {
        self.tx.generation.load(Ordering::Acquire)
    }

    pub(crate) fn rejection_counters(&self) -> SequenceRejectionCounters {
        SequenceRejectionCounters {
            future: self.rx.future_rejections.load(Ordering::Acquire),
            stale: self.rx.stale_rejections.load(Ordering::Acquire),
            duplicate: self.rx.duplicate_rejections.load(Ordering::Acquire),
        }
    }

    #[cfg(test)]
    pub(crate) fn remaining_outbound_sequences(
        &self,
        session_ids: impl IntoIterator<Item = SessionId>,
    ) -> Option<u64> {
        session_ids
            .into_iter()
            .try_fold(0_u64, |total, session_id| {
                let allocated = self
                    .tx
                    .transmit_windows
                    .iter()
                    .find(|session| session.session_id() == Some(session_id))?
                    .allocated();
                let remaining = pkthere_wire::USABLE_ICMP_SEQUENCE_CARDINALITY_V1
                    .get()
                    .checked_sub(allocated)?;
                total.checked_add(u64::from(remaining))
            })
    }
}
