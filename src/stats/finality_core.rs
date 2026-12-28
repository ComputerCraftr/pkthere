use crate::atomic_core::{
    AtomicU8Authority, AtomicU64Authority, AtomicU64Value, DeferredSpscConsumerV1,
    DeferredSpscProducerV1, DeferredSpscPushErrorV1, StatsPublicationOrderError,
    accept_stats_delta, accept_stats_flush_marker,
};

// Final statistics publication is process-wide and one-shot in V1. Keeping
// this generation private to the transaction core prevents a caller from
// fabricating or pairing a numeric epoch with the wrong producer authority.
const FINAL_FLUSH_GENERATION_V1: u64 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum StatsPublicationKind {
    Delta,
    FlushMarker,
}

#[derive(Debug)]
#[must_use = "stats publication ownership must be queued, returned, or explicitly discarded"]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
pub(super) struct StatsPublicationV1<Delta> {
    pub(super) kind: StatsPublicationKind,
    pub(super) sequence: u64,
    pub(super) delta: Delta,
    pub(super) generation: u64,
    pub(super) through_sequence: u64,
    owner_identity: usize,
}

impl<Delta: Default> StatsPublicationV1<Delta> {
    pub(super) fn delta(sequence: u64, delta: Delta) -> Self {
        Self {
            kind: StatsPublicationKind::Delta,
            sequence,
            delta,
            generation: 0,
            through_sequence: 0,
            owner_identity: 0,
        }
    }

    fn flush_marker(generation: u64, through_sequence: u64, owner_identity: usize) -> Self {
        Self {
            kind: StatsPublicationKind::FlushMarker,
            sequence: 0,
            delta: Delta::default(),
            generation,
            through_sequence,
            owner_identity,
        }
    }

    pub(super) fn discard_after_failed_publication(self) {}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum StatsSealingResult {
    Sealed,
    DeadlineExceeded,
}

/// Consuming ownership of one producer's sealing phase.
#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct StatsProducerSealingV1<'finality, Lifecycle, Generation>
where
    Lifecycle: AtomicU8Authority,
    Generation: AtomicU64Value + AtomicU64Authority,
{
    finality: &'finality StatsFinalityV1<Lifecycle, Generation>,
    armed: bool,
}

#[must_use = "a bound stats sealing request must begin exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct StatsProducerSealingRequestV1<'finality, Lifecycle, Generation>
where
    Lifecycle: AtomicU8Authority,
    Generation: AtomicU64Value + AtomicU64Authority,
{
    pub(in crate::stats) finality: &'finality StatsFinalityV1<Lifecycle, Generation>,
}

impl<'finality, Lifecycle, Generation>
    StatsProducerSealingRequestV1<'finality, Lifecycle, Generation>
where
    Lifecycle: AtomicU8Authority,
    Generation: AtomicU64Value + AtomicU64Authority,
{
    pub(super) fn begin(
        self,
    ) -> Result<StatsProducerSealingV1<'finality, Lifecycle, Generation>, StatsFinalityError> {
        self.finality
            .lifecycle
            .compare_release(
                ProducerLifecycle::Running as u8,
                ProducerLifecycle::Sealing as u8,
            )
            .map_err(|observed| self.finality.observed_lifecycle_error(observed))?;
        self.finality
            .lifecycle_generation
            .store_release(FINAL_FLUSH_GENERATION_V1);
        Ok(StatsProducerSealingV1 {
            finality: self.finality,
            armed: true,
        })
    }
}

impl<Lifecycle, Generation> StatsProducerSealingV1<'_, Lifecycle, Generation>
where
    Lifecycle: AtomicU8Authority,
    Generation: AtomicU64Value + AtomicU64Authority,
{
    pub(super) fn queue_flush_marker<Delta: Default, const N: usize>(
        &self,
        producer: &mut DeferredSpscProducerV1<StatsPublicationV1<Delta>, N>,
        progress: &mut StatsPublicationProgressV1,
        through_sequence: u64,
    ) -> QueuedStatsPublicationV1<Delta> {
        self.finality.queue_publication(
            producer,
            progress,
            StatsPublicationV1::flush_marker(
                FINAL_FLUSH_GENERATION_V1,
                through_sequence,
                self.finality.owner_identity(),
            ),
        )
    }

    pub(super) fn queue_publication<Delta, const N: usize>(
        &self,
        producer: &mut DeferredSpscProducerV1<StatsPublicationV1<Delta>, N>,
        progress: &mut StatsPublicationProgressV1,
        publication: StatsPublicationV1<Delta>,
    ) -> QueuedStatsPublicationV1<Delta> {
        self.finality
            .queue_publication(producer, progress, publication)
    }

    pub(super) fn finish(mut self) -> Result<(), StatsFinalityError> {
        let generation = FINAL_FLUSH_GENERATION_V1;
        if AtomicU64Value::load_acquire(&self.finality.marker_queued_generation) != generation {
            return Err(StatsFinalityError::MarkerNotQueued);
        }
        if AtomicU64Value::load_acquire(&self.finality.lifecycle_generation) != generation {
            return Err(self
                .finality
                .observed_lifecycle_error(self.finality.lifecycle.load_acquire()));
        }
        self.finality
            .lifecycle
            .compare_release(
                ProducerLifecycle::Sealing as u8,
                ProducerLifecycle::Sealed as u8,
            )
            .map_err(|observed| self.finality.observed_lifecycle_error(observed))?;
        self.armed = false;
        Ok(())
    }

    pub(super) fn abandon(mut self) -> Result<bool, StatsFinalityError> {
        let abandoned = self.finality.abandon()?;
        self.armed = false;
        Ok(abandoned)
    }
}

impl<Lifecycle, Generation> Drop for StatsProducerSealingV1<'_, Lifecycle, Generation>
where
    Lifecycle: AtomicU8Authority,
    Generation: AtomicU64Value + AtomicU64Authority,
{
    #[doc = "pkthere-allocation-owner|allocation-drop-stats-finality-core-statsproducersealing-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            match self.finality.lifecycle.compare_release(
                ProducerLifecycle::Sealing as u8,
                ProducerLifecycle::Abandoned as u8,
            ) {
                Ok(_) | Err(_) => {}
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum ProducerLifecycle {
    Unclaimed = 0,
    Running = 1,
    Sealing = 2,
    Sealed = 3,
    Abandoned = 4,
    Claiming = 5,
}

impl ProducerLifecycle {
    fn decode(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Unclaimed),
            1 => Some(Self::Running),
            2 => Some(Self::Sealing),
            3 => Some(Self::Sealed),
            4 => Some(Self::Abandoned),
            5 => Some(Self::Claiming),
            _ => None,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum StatsFinalityError {
    CorruptedLifecycle(u8),
    InvalidLifecycle(ProducerLifecycle),
    MarkerGenerationMismatch,
    MarkerOwnerMismatch,
    MarkerNotQueued,
    PublicationOrder(StatsPublicationOrderError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub(super) enum StatsFinalPublicationDispositionV1 {
    Complete,
    Incomplete,
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub(super) enum AcceptedStatsPublicationV1<Delta> {
    Delta(Delta),
    FlushMarker,
}

#[derive(Debug)]
#[must_use]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
pub(super) enum QueuedStatsPublicationV1<Delta> {
    Queued(StatsPublicationReceiptV1),
    Returned(StatsPublicationV1<Delta>),
    Failed(StatsPublicationV1<Delta>),
}

#[derive(Debug)]
#[must_use = "queued publication receipt must update exact local progress"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(super) struct StatsPublicationReceiptV1 {
    _published: (),
}

impl StatsPublicationReceiptV1 {
    pub(super) fn terminalize(self) {}
}

/// Local progress belongs to the exact claimed SPSC producer. Publication
/// updates it before returning a receipt, never by handing sequence/kind
/// scalars to the recorder for a second caller-ordered operation.
#[derive(Debug)]
#[doc = "pkthere-semantic-classification|registered-authority-owner"]
#[must_use = "stats publication progress must bind its exact producer terminal"]
pub(super) struct StatsPublicationProgressV1 {
    owner_identity: usize,
    next_sequence: u64,
    last_queued_sequence: u64,
    flush_marker_queued: bool,
    sequence_exhausted: bool,
}

impl StatsPublicationProgressV1 {
    pub(super) const fn next_sequence(&self) -> u64 {
        self.next_sequence
    }
    pub(super) const fn last_queued_sequence(&self) -> u64 {
        self.last_queued_sequence
    }
    pub(super) const fn flush_marker_queued(&self) -> bool {
        self.flush_marker_queued
    }
    pub(super) const fn sequence_exhausted(&self) -> bool {
        self.sequence_exhausted
    }
}

/// Successful queue publication bound to the exact kind/sequence that crossed
/// the producer boundary. Only the winning `try_push` branch can mint this
/// private transaction; consuming it is the sole receipt constructor.
#[must_use = "a won statistics publication must mint its exact receipt"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
struct WonStatsPublicationPushV1<'progress> {
    kind: StatsPublicationKind,
    sequence: u64,
    progress: &'progress mut StatsPublicationProgressV1,
}

impl WonStatsPublicationPushV1<'_> {
    fn into_receipt(self) -> StatsPublicationReceiptV1 {
        match self.kind {
            StatsPublicationKind::Delta => {
                self.progress.last_queued_sequence = self.sequence;
                if let Some(next) = self.sequence.checked_add(1) {
                    self.progress.next_sequence = next;
                } else {
                    self.progress.sequence_exhausted = true;
                }
            }
            StatsPublicationKind::FlushMarker => self.progress.flush_marker_queued = true,
        }
        StatsPublicationReceiptV1 { _published: () }
    }
}

/// The production queue-facing lifecycle for one statistics producer.
///
/// This core owns claim, sealing, final-marker publication, ordered
/// consumption, acknowledgement, and abandonment. Production and Loom use
/// the same methods with different atomic and bounded-queue backends.
#[doc = "pkthere-semantic-classification|atomic-authority-owner"]
pub(super) struct StatsFinalityV1<Lifecycle, Generation> {
    lifecycle: Lifecycle,
    lifecycle_generation: Generation,
    producer_identity: Generation,
    marker_queued_generation: Generation,
    acknowledged_generation: Generation,
}

impl<Lifecycle, Generation> StatsFinalityV1<Lifecycle, Generation>
where
    Lifecycle: AtomicU8Authority,
    Generation: AtomicU64Value + AtomicU64Authority,
{
    pub(super) fn new(
        lifecycle: Lifecycle,
        lifecycle_generation: Generation,
        producer_identity: Generation,
        marker_queued_generation: Generation,
        acknowledged_generation: Generation,
    ) -> Self {
        Self {
            lifecycle,
            lifecycle_generation,
            producer_identity,
            marker_queued_generation,
            acknowledged_generation,
        }
    }

    pub(super) fn lifecycle(&self) -> Result<ProducerLifecycle, StatsFinalityError> {
        let value = self.lifecycle.load_acquire();
        ProducerLifecycle::decode(value).ok_or(StatsFinalityError::CorruptedLifecycle(value))
    }

    #[cfg(test)]
    pub(super) fn sealing_request_for_test(
        &self,
    ) -> StatsProducerSealingRequestV1<'_, Lifecycle, Generation> {
        StatsProducerSealingRequestV1 { finality: self }
    }

    pub(super) fn claim<Delta, const N: usize>(
        &self,
        producer: &DeferredSpscProducerV1<StatsPublicationV1<Delta>, N>,
    ) -> Result<StatsPublicationProgressV1, StatsFinalityError> {
        self.lifecycle
            .compare_release(
                ProducerLifecycle::Unclaimed as u8,
                ProducerLifecycle::Claiming as u8,
            )
            .map_err(|observed| self.observed_lifecycle_error(observed))?;
        self.producer_identity
            .store_release(producer.channel_identity() as u64);
        self.lifecycle
            .compare_release(
                ProducerLifecycle::Claiming as u8,
                ProducerLifecycle::Running as u8,
            )
            .map(|_| StatsPublicationProgressV1 {
                owner_identity: producer.channel_identity(),
                next_sequence: 1,
                last_queued_sequence: 0,
                flush_marker_queued: false,
                sequence_exhausted: false,
            })
            .map_err(|observed| self.observed_lifecycle_error(observed))
    }

    pub(super) fn queue_publication<Delta, const N: usize>(
        &self,
        producer: &mut DeferredSpscProducerV1<StatsPublicationV1<Delta>, N>,
        progress: &mut StatsPublicationProgressV1,
        publication: StatsPublicationV1<Delta>,
    ) -> QueuedStatsPublicationV1<Delta> {
        if AtomicU64Value::load_acquire(&self.producer_identity)
            != producer.channel_identity() as u64
            || progress.owner_identity != producer.channel_identity()
        {
            return QueuedStatsPublicationV1::Returned(publication);
        }
        let valid = match publication.kind {
            StatsPublicationKind::Delta => {
                matches!(
                    self.lifecycle(),
                    Ok(ProducerLifecycle::Running | ProducerLifecycle::Sealing)
                ) && AtomicU64Value::load_acquire(&self.marker_queued_generation) == 0
            }
            StatsPublicationKind::FlushMarker => {
                self.lifecycle() == Ok(ProducerLifecycle::Sealing)
                    && publication.owner_identity == self.owner_identity()
                    && AtomicU64Value::load_acquire(&self.lifecycle_generation)
                        == publication.generation
                    && AtomicU64Value::load_acquire(&self.marker_queued_generation) == 0
            }
        };
        if !valid {
            return QueuedStatsPublicationV1::Returned(publication);
        }
        let marker_generation = publication.generation;
        let marker = publication.kind == StatsPublicationKind::FlushMarker;
        let publication_kind = publication.kind;
        let publication_sequence = publication.sequence;
        match producer.try_push(publication) {
            Ok(()) => {}
            Err(DeferredSpscPushErrorV1::Full(publication)) => {
                return QueuedStatsPublicationV1::Returned(publication);
            }
            Err(
                DeferredSpscPushErrorV1::ConsumerClosed(publication)
                | DeferredSpscPushErrorV1::CursorExhausted(publication)
                | DeferredSpscPushErrorV1::Corrupted(publication),
            ) => return QueuedStatsPublicationV1::Failed(publication),
        };
        if marker {
            self.marker_queued_generation
                .store_release(marker_generation);
        }
        QueuedStatsPublicationV1::Queued(
            WonStatsPublicationPushV1 {
                kind: publication_kind,
                sequence: publication_sequence,
                progress,
            }
            .into_receipt(),
        )
    }

    pub(super) fn accept_next<Delta, const N: usize>(
        &self,
        consumer: &mut DeferredSpscConsumerV1<StatsPublicationV1<Delta>, N>,
        last_sequence: &mut u64,
    ) -> Result<Option<AcceptedStatsPublicationV1<Delta>>, StatsFinalityError> {
        let publication = consumer.try_pop().map_err(|_| {
            StatsFinalityError::PublicationOrder(StatsPublicationOrderError::UnexpectedSequence)
        })?;
        let Some(publication) = publication else {
            return Ok(None);
        };
        self.accept_publication(publication, last_sequence)
            .map(Some)
    }

    pub(super) fn accept_publication<Delta>(
        &self,
        publication: StatsPublicationV1<Delta>,
        last_sequence: &mut u64,
    ) -> Result<AcceptedStatsPublicationV1<Delta>, StatsFinalityError> {
        match publication.kind {
            StatsPublicationKind::Delta => {
                accept_stats_delta(last_sequence, publication.sequence)
                    .map_err(StatsFinalityError::PublicationOrder)?;
                Ok(AcceptedStatsPublicationV1::Delta(publication.delta))
            }
            StatsPublicationKind::FlushMarker => {
                if publication.owner_identity != self.owner_identity() {
                    return Err(StatsFinalityError::MarkerOwnerMismatch);
                }
                if AtomicU64Value::load_acquire(&self.lifecycle_generation)
                    != publication.generation
                {
                    return Err(StatsFinalityError::MarkerGenerationMismatch);
                }
                accept_stats_flush_marker(*last_sequence, publication.through_sequence)
                    .map_err(StatsFinalityError::PublicationOrder)?;
                self.acknowledged_generation
                    .store_release(publication.generation);
                Ok(AcceptedStatsPublicationV1::FlushMarker)
            }
        }
    }

    pub(super) fn acknowledged(&self) -> Result<bool, StatsFinalityError> {
        Ok(match self.lifecycle()? {
            ProducerLifecycle::Unclaimed | ProducerLifecycle::Abandoned => true,
            ProducerLifecycle::Claiming
            | ProducerLifecycle::Running
            | ProducerLifecycle::Sealing => false,
            ProducerLifecycle::Sealed => {
                AtomicU64Value::load_acquire(&self.lifecycle_generation)
                    == FINAL_FLUSH_GENERATION_V1
                    && AtomicU64Value::load_acquire(&self.acknowledged_generation)
                        >= FINAL_FLUSH_GENERATION_V1
            }
        })
    }

    pub(super) fn abandon(&self) -> Result<bool, StatsFinalityError> {
        loop {
            let observed = self.lifecycle.load_acquire();
            let lifecycle = ProducerLifecycle::decode(observed)
                .ok_or(StatsFinalityError::CorruptedLifecycle(observed))?;
            if matches!(
                lifecycle,
                ProducerLifecycle::Unclaimed
                    | ProducerLifecycle::Sealed
                    | ProducerLifecycle::Abandoned
            ) {
                return Ok(false);
            }
            if self
                .lifecycle
                .compare_release(observed, ProducerLifecycle::Abandoned as u8)
                .is_ok()
            {
                return Ok(true);
            }
        }
    }

    #[cfg(test)]
    pub(super) fn acknowledged_generation_for_test(&self) -> u64 {
        AtomicU64Value::load_acquire(&self.acknowledged_generation)
    }

    fn observed_lifecycle_error(&self, observed: u8) -> StatsFinalityError {
        ProducerLifecycle::decode(observed).map_or(
            StatsFinalityError::CorruptedLifecycle(observed),
            StatsFinalityError::InvalidLifecycle,
        )
    }

    fn owner_identity(&self) -> usize {
        std::ptr::from_ref(self).addr()
    }
}

#[cfg(all(test, not(loom)))]
mod allocation_tests {
    use super::{
        ProducerLifecycle, QueuedStatsPublicationV1, StatsFinalityV1, StatsProducerSealingV1,
        StatsPublicationV1,
    };
    use crate::allocation_test_support::count_allocations;
    use crate::atomic_core::deferred_spsc_v1;
    use crate::authority::AtomicProtocolId::StatsFinality;
    use crate::authority::AuthorityAtomic;
    use crate::authority::tags::StatsPublication;
    use std::sync::atomic::{AtomicU8, AtomicU64};

    type TestLifecycle = AuthorityAtomic<StatsPublication, AtomicU8>;
    type TestGeneration = AuthorityAtomic<StatsPublication, AtomicU64>;
    type TestFinality = StatsFinalityV1<TestLifecycle, TestGeneration>;

    fn finality() -> TestFinality {
        StatsFinalityV1::new(
            AuthorityAtomic::new_u8(ProducerLifecycle::Unclaimed as u8, StatsFinality),
            AuthorityAtomic::new_u64(0, StatsFinality),
            AuthorityAtomic::new_u64(0, StatsFinality),
            AuthorityAtomic::new_u64(0, StatsFinality),
            AuthorityAtomic::new_u64(0, StatsFinality),
        )
    }

    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-stats-finality-core-statsproducersealing-drop|drop"]
    fn producer_sealing_armed_drop_is_allocation_free_and_publishes_fixed_abandonment() {
        let finality = finality();
        let (producer, consumer) = deferred_spsc_v1::<StatsPublicationV1<()>, 1>()
            .expect("construct production bounded stats lane");
        let progress = finality
            .claim(&producer)
            .expect("claim exact production producer authority");
        assert_eq!(progress.next_sequence(), 1);
        let owner: StatsProducerSealingV1<'_, TestLifecycle, TestGeneration> = finality
            .sealing_request_for_test()
            .begin()
            .expect("begin production sealing");
        let ((), allocations) = count_allocations(|| drop(owner));
        assert_eq!(allocations, 0);
        assert_eq!(finality.lifecycle(), Ok(ProducerLifecycle::Abandoned));
        producer.terminal_release();
        consumer.close();
    }

    #[test]
    #[doc = "pkthere-allocation-supplement|stats-publication-progress-pairing-v1"]
    fn receipt_already_committed_exact_progress_without_allocation_or_caller_pairing() {
        let owner = finality();
        let foreign = finality();
        let (mut producer, consumer) =
            deferred_spsc_v1::<StatsPublicationV1<()>, 1>().expect("owner queue");
        let (other_producer, other_consumer) =
            deferred_spsc_v1::<StatsPublicationV1<()>, 1>().expect("foreign queue");
        let mut progress = owner.claim(&producer).expect("claim owner");
        let mut wrong_progress = foreign.claim(&other_producer).expect("claim foreign");
        let publication = StatsPublicationV1::delta(1, ());
        let (returned, allocations) = count_allocations(|| {
            owner.queue_publication(&mut producer, &mut wrong_progress, publication)
        });
        assert_eq!(allocations, 0);
        let QueuedStatsPublicationV1::Returned(publication) = returned else {
            panic!("foreign progress cannot publish");
        };
        assert_eq!(wrong_progress.next_sequence(), 1);
        let (queued, allocations) = count_allocations(|| {
            owner.queue_publication(&mut producer, &mut progress, publication)
        });
        assert_eq!(allocations, 0);
        let QueuedStatsPublicationV1::Queued(receipt) = queued else {
            panic!("exact progress publishes");
        };
        assert_eq!(progress.next_sequence(), 2);
        assert_eq!(progress.last_queued_sequence(), 1);
        receipt.terminalize();
        producer.terminal_release();
        other_producer.terminal_release();
        consumer.close();
        other_consumer.close();
    }
}
