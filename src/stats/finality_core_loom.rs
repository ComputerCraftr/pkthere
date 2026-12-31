#![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

use super::finality_core::{
    AcceptedStatsPublication, HintChannelFull, ProducerLifecycle, QueuedStatsPublication,
    ReadyHintChannel, StatsFinalityCore, StatsFinalityError, StatsPublication,
    StatsPublicationQueue, StatsReadyHints, StatsSealingOwner, StatsSealingResult,
    StatsSealingTransaction,
};
use crate::atomic_core::StatsPublicationOrderError;
use loom::sync::atomic::{AtomicBool, AtomicU8, AtomicU64};
use loom::sync::{Arc, Mutex};
use loom::thread;
use std::collections::VecDeque;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct TinyDelta(u8);

struct HintSlot(Mutex<Option<usize>>);

impl ReadyHintChannel for HintSlot {
    fn try_notify(&self, index: usize) -> Result<(), HintChannelFull> {
        let mut slot = self.0.lock().expect("hint slot");
        if slot.is_some() {
            return Err(HintChannelFull);
        }
        *slot = Some(index);
        Ok(())
    }
}

struct ModeledQueue {
    capacity: usize,
    reverse_delivery: bool,
    values: Mutex<VecDeque<StatsPublication<TinyDelta>>>,
}

impl ModeledQueue {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            reverse_delivery: false,
            values: Mutex::new(VecDeque::new()),
        }
    }
}

impl StatsPublicationQueue<TinyDelta> for ModeledQueue {
    fn push_publication(
        &self,
        publication: StatsPublication<TinyDelta>,
    ) -> Result<(), StatsPublication<TinyDelta>> {
        let mut values = self.values.lock().expect("modeled queue push");
        if values.len() == self.capacity {
            return Err(publication);
        }
        values.push_back(publication);
        Ok(())
    }

    fn pop_publication(&self) -> Option<StatsPublication<TinyDelta>> {
        let mut queue = self.values.lock().expect("modeled queue pop");
        if self.reverse_delivery {
            queue.pop_back()
        } else {
            queue.pop_front()
        }
    }

    fn queue_is_empty(&self) -> bool {
        self.values.lock().expect("modeled queue state").is_empty()
    }
}

type LoomFinality = StatsFinalityCore<AtomicU8, AtomicU64, AtomicBool, ModeledQueue>;

struct LoomSealingOwner {
    core: Arc<LoomFinality>,
    pending: Option<StatsPublication<TinyDelta>>,
    marker_generation: u64,
    queued_generation: u64,
    deadline_reached: bool,
}

impl LoomSealingOwner {
    fn marker(core: Arc<LoomFinality>, generation: u64, through_sequence: u64) -> Self {
        Self {
            core,
            pending: Some(StatsPublication::flush_marker(generation, through_sequence)),
            marker_generation: generation,
            queued_generation: 0,
            deadline_reached: false,
        }
    }
}

impl StatsSealingOwner for LoomSealingOwner {
    type Error = StatsFinalityError;

    fn begin_sealing(&self, generation: u64) -> Result<(), Self::Error> {
        self.core.begin_sealing(generation)
    }

    fn drive_sealing_once(&mut self, _generation: u64) -> Result<(), Self::Error> {
        let Some(publication) = self.pending.take() else {
            return Ok(());
        };
        match self.core.queue_publication(publication) {
            QueuedStatsPublication::Queued { .. } => {
                self.queued_generation = self.marker_generation;
            }
            QueuedStatsPublication::Returned(publication) => {
                self.pending = Some(publication);
                let lifecycle = self.core.lifecycle()?;
                if lifecycle != ProducerLifecycle::Sealing {
                    return Err(StatsFinalityError::InvalidLifecycle(lifecycle));
                }
            }
        }
        Ok(())
    }

    fn marker_is_queued(&self, generation: u64) -> bool {
        self.queued_generation >= generation
    }

    fn deadline_reached(&self) -> bool {
        self.deadline_reached
    }

    fn wait_before_retry(&self) {}

    fn finish_sealing(&self, generation: u64) -> Result<(), Self::Error> {
        self.core.finish_sealing(generation)
    }

    fn abandon_sealing(&self) {
        let _result = self.core.abandon();
    }
}

fn core(capacity: usize) -> LoomFinality {
    core_with_queue(ModeledQueue::new(capacity))
}

fn core_with_queue(queue: ModeledQueue) -> LoomFinality {
    StatsFinalityCore::new(
        AtomicU8::new(ProducerLifecycle::Unclaimed as u8),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicBool::new(false),
        AtomicU64::new(0),
        queue,
    )
}

#[doc = "evidence: stats-finality-fifo-marker"]
#[test]
fn production_stats_core_acknowledges_only_a_fifo_marker_after_its_delta() {
    loom::model(|| {
        let core = Arc::new(core(2));
        core.claim().expect("claim producer");
        assert!(matches!(
            core.queue_publication(StatsPublication::delta(1, TinyDelta(7))),
            QueuedStatsPublication::Queued { .. }
        ));
        let sealing =
            StatsSealingTransaction::begin(LoomSealingOwner::marker(Arc::clone(&core), 3, 1), 3)
                .expect("begin sealing transaction");

        let producer_core = Arc::clone(&core);
        let producer = thread::spawn(move || {
            drop(producer_core);
            sealing.seal()
        });

        let aggregator_core = Arc::clone(&core);
        let aggregator = thread::spawn(move || {
            let mut last_sequence = 0;
            let first = aggregator_core
                .accept_next(&mut last_sequence)
                .expect("accept first publication");
            let second = aggregator_core
                .accept_next(&mut last_sequence)
                .expect("accept second publication");
            (first, second, last_sequence)
        });

        assert_eq!(
            producer.join().expect("producer actor"),
            Ok(StatsSealingResult::Sealed)
        );
        let (first, second, last_sequence) = aggregator.join().expect("aggregator actor");
        assert!(matches!(
            first,
            Some(AcceptedStatsPublication::Delta(TinyDelta(7)))
        ));
        if second.is_none() {
            let mut eventual_last_sequence = last_sequence;
            assert!(matches!(
                core.accept_next(&mut eventual_last_sequence)
                    .expect("eventual marker"),
                Some(AcceptedStatsPublication::FlushMarker)
            ));
        } else {
            assert!(matches!(
                second,
                Some(AcceptedStatsPublication::FlushMarker)
            ));
        }
        let acknowledged = core.acknowledged(3).expect("final acknowledgement");
        assert!(acknowledged);
    });
}

#[doc = "evidence: stats-finality-queue-full"]
#[test]
fn production_stats_core_queue_full_returns_owned_delta_for_exact_retry() {
    loom::model(|| {
        let core = core(1);
        core.claim().expect("claim producer");
        assert!(matches!(
            core.queue_publication(StatsPublication::delta(1, TinyDelta(5))),
            QueuedStatsPublication::Queued { .. }
        ));
        let QueuedStatsPublication::Returned(retained) =
            core.queue_publication(StatsPublication::delta(2, TinyDelta(9)))
        else {
            panic!("full queue must return the exact publication");
        };
        assert_eq!((retained.sequence, retained.delta), (2, TinyDelta(9)));

        let mut last_sequence = 0;
        assert!(matches!(
            core.accept_next(&mut last_sequence)
                .expect("accept first delta"),
            Some(AcceptedStatsPublication::Delta(TinyDelta(5)))
        ));
        assert!(matches!(
            core.queue_publication(retained),
            QueuedStatsPublication::Queued { .. }
        ));
        assert!(matches!(
            core.accept_next(&mut last_sequence)
                .expect("accept retained delta"),
            Some(AcceptedStatsPublication::Delta(TinyDelta(9)))
        ));
        assert_eq!(last_sequence, 2);
    });
}

// Force the collector's last check between a full send and the sender's
// recovery store. The weakened channel acknowledges but loses the retry.
struct DrainOnFull<'a> {
    hints: &'a StatsReadyHints<AtomicBool>,
    slot: HintSlot,
    lose_retry: bool,
}

impl ReadyHintChannel for DrainOnFull<'_> {
    fn try_notify(&self, index: usize) -> Result<(), HintChannelFull> {
        let mut slot = self.slot.0.lock().expect("collector hint");
        if let Some(first) = slot.take() {
            assert_eq!(first, 0);
            assert!(!self.hints.claim_recovery());
            return Err(HintChannelFull);
        }
        if !self.lose_retry {
            *slot = Some(index);
        }
        Ok(())
    }
}

fn assert_hint_retry_after_drain(lose_retry: bool) {
    let core = core(1);
    core.claim().expect("producer");
    let hints = StatsReadyHints::new(AtomicBool::new(true));
    let channel = DrainOnFull {
        hints: &hints,
        slot: HintSlot(Mutex::new(Some(0))),
        lose_retry,
    };
    assert!(matches!(
        core.queue_publication(StatsPublication::delta(1, TinyDelta(7))),
        QueuedStatsPublication::Queued {
            notify_required: true,
            notification_generation_exhausted: false
        }
    ));
    hints.notify(&channel, 1);
    let wake = channel.slot.0.lock().expect("retried hint").take();
    assert_eq!(wake, if lose_retry { None } else { Some(1) });
    // Even a pending sweep cannot wake an already sleeping collector.
    assert!(hints.claim_recovery());
    assert!(!hints.claim_recovery());
    let mut sequence = 0;
    assert_eq!(
        core.accept_next(&mut sequence),
        Ok(Some(AcceptedStatsPublication::Delta(TinyDelta(7))))
    );
    assert_eq!(sequence, 1);
    assert_eq!(core.accept_next(&mut sequence), Ok(None));
}

#[doc = "evidence: stats-finality-notification"]
#[test]
fn production_stats_core_notification_clear_recheck_cannot_lose_publication() {
    loom::model(|| {
        assert_hint_retry_after_drain(false);
        assert_hint_retry_after_drain(true);
    });
    loom::model(|| {
        let core = Arc::new(core(2));
        core.claim().expect("claim producer");
        assert!(matches!(
            core.queue_publication(StatsPublication::delta(1, TinyDelta(1))),
            QueuedStatsPublication::Queued {
                notify_required: true,
                notification_generation_exhausted: false,
            }
        ));

        // The first ready hint was consumed. Race a second publication
        // against clearing the pending bit after one bounded collector turn.
        let hints = Arc::new(StatsReadyHints::new(AtomicBool::new(true)));
        let channel = Arc::new(HintSlot(Mutex::new(None)));
        let collector_hints = Arc::clone(&hints);
        let collector_channel = Arc::clone(&channel);
        let aggregator_core = Arc::clone(&core);
        let aggregator = thread::spawn(move || {
            let observed_generation = aggregator_core.ready_generation();
            let mut last_sequence = 0;
            let first = aggregator_core.accept_next(&mut last_sequence);
            if aggregator_core.rearm_notification(observed_generation) {
                collector_hints.notify(&*collector_channel, 0);
            }
            (first, last_sequence)
        });

        let producer_core = Arc::clone(&core);
        let producer_channel = Arc::clone(&channel);
        let producer = thread::spawn(move || {
            let second = producer_core.queue_publication(StatsPublication::delta(2, TinyDelta(2)));
            if matches!(
                second,
                QueuedStatsPublication::Queued {
                    notify_required: true,
                    ..
                }
            ) {
                hints.notify(&*producer_channel, 0);
            }
            second
        });

        let (first, mut last_sequence) = aggregator.join().expect("aggregator actor");
        let second = producer.join().expect("producer actor");
        assert_eq!(
            first,
            Ok(Some(AcceptedStatsPublication::Delta(TinyDelta(1))))
        );
        assert_eq!(last_sequence, 1);
        assert!(matches!(
            second,
            QueuedStatsPublication::Queued {
                notification_generation_exhausted: false,
                ..
            }
        ));
        assert_eq!(channel.0.lock().expect("collector hint").take(), Some(0));
        assert_eq!(
            core.accept_next(&mut last_sequence),
            Ok(Some(AcceptedStatsPublication::Delta(TinyDelta(2))))
        );
        assert_eq!(last_sequence, 2);
        assert_eq!(core.accept_next(&mut last_sequence), Ok(None));
    });

    // One slot initially contains a different producer's ready hint.
    // Race its consumption against delivery of the next publication.
    loom::model(|| {
        let hints = Arc::new(StatsReadyHints::new(AtomicBool::new(true)));
        let channel = Arc::new(HintSlot(Mutex::new(Some(0))));
        let sender = Arc::clone(&hints);
        let slot = Arc::clone(&channel);
        let producer = thread::spawn(move || sender.notify(&*slot, 1));
        assert_eq!(channel.0.lock().expect("first hint").take(), Some(0));
        let sweep = hints.claim_recovery();
        producer.join().expect("sender");
        assert!(
            sweep || *channel.0.lock().expect("retry hint") == Some(1),
            "collector slept through a lost ready hint"
        );
    });
}

#[doc = "evidence: stats-finality-abandonment"]
#[test]
fn production_stats_core_sealing_and_abandonment_have_one_terminal_owner() {
    loom::model(|| {
        let core = Arc::new(core(1));
        core.claim().expect("claim producer");

        let sealing_core = Arc::clone(&core);
        let sealing = thread::spawn(move || {
            StatsSealingTransaction::begin(LoomSealingOwner::marker(sealing_core, 4, 0), 4)
                .and_then(StatsSealingTransaction::seal)
        });
        let abandon_core = Arc::clone(&core);
        let abandon = thread::spawn(move || abandon_core.abandon());

        let result = sealing.join().expect("sealing actor");
        let abandoned = abandon
            .join()
            .expect("abandon actor")
            .expect("valid lifecycle");
        let lifecycle = core.lifecycle().expect("terminal lifecycle");
        if abandoned {
            assert_eq!(lifecycle, ProducerLifecycle::Abandoned);
            assert_eq!(
                result,
                Err(StatsFinalityError::InvalidLifecycle(
                    ProducerLifecycle::Abandoned
                ))
            );
        } else {
            assert_eq!(lifecycle, ProducerLifecycle::Sealed);
            assert_eq!(result, Ok(StatsSealingResult::Sealed));
        }
    });

    // A full queue forces the same transaction down its deadline path.
    // Only abandonment owns finality here. The prior delta remains drainable.
    loom::model(|| {
        let core = Arc::new(core(1));
        core.claim().expect("claim producer");
        assert!(matches!(
            core.queue_publication(StatsPublication::delta(1, TinyDelta(7))),
            QueuedStatsPublication::Queued { .. }
        ));
        let mut owner = LoomSealingOwner::marker(Arc::clone(&core), 4, 1);
        owner.deadline_reached = true;
        let sealing = StatsSealingTransaction::begin(owner, 4).expect("begin sealing");
        assert_eq!(sealing.seal(), Ok(StatsSealingResult::DeadlineExceeded));
        assert_eq!(core.lifecycle(), Ok(ProducerLifecycle::Abandoned));
        let mut last_sequence = 0;
        assert_eq!(
            core.accept_next(&mut last_sequence),
            Ok(Some(AcceptedStatsPublication::Delta(TinyDelta(7))))
        );
        assert_eq!(last_sequence, 1);
        assert_eq!(core.accept_next(&mut last_sequence), Ok(None));
    });
}

#[doc = "evidence: stats-finality-weakened-order"]
#[test]
fn weakened_marker_before_delta_is_rejected_by_the_production_consumer() {
    loom::model(|| {
        // Weaken only the modeled backend. The publication and consumer
        // both use the same methods as the positive FIFO control.
        let mut queue = ModeledQueue::new(2);
        queue.reverse_delivery = true;
        let core = Arc::new(core_with_queue(queue));
        core.claim().expect("claim producer");
        assert!(matches!(
            core.queue_publication(StatsPublication::delta(1, TinyDelta(7))),
            QueuedStatsPublication::Queued { .. }
        ));
        let owner = LoomSealingOwner::marker(Arc::clone(&core), 8, 1);
        let sealing = StatsSealingTransaction::begin(owner, 8).expect("begin sealing");
        assert_eq!(sealing.seal(), Ok(StatsSealingResult::Sealed));
        let mut last_sequence = 0;
        assert_eq!(
            core.accept_next(&mut last_sequence),
            Err(StatsFinalityError::PublicationOrder(
                StatsPublicationOrderError::MarkerBeforeDelta
            ))
        );
        assert_eq!(last_sequence, 0);
        assert_eq!(core.acknowledged(8), Ok(false));
        assert_eq!(
            core.accept_next(&mut last_sequence),
            Ok(Some(AcceptedStatsPublication::Delta(TinyDelta(7))))
        );
        assert_eq!(last_sequence, 1);
        assert_eq!(core.acknowledged(8), Ok(false));
    });
}
