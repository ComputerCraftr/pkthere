use crate::app_runtime::RuntimeWorkspaceCapacityV1;
use crate::authority::AtomicProtocolId::MaintenanceDeadlineIndex;
use crate::authority::AuthorityAtomic;
use crate::authority::clone_shared_owner;
use crate::authority::tags::Maintenance;
use crate::cli::MAX_WORKER_PAIRS;
use crate::runtime_support::RuntimeFailure;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

const WORD_BITS: usize = u64::BITS as usize;
const MAX_DIRTY_WORDS: usize = MAX_WORKER_PAIRS.div_ceil(WORD_BITS);

pub(super) const fn workspace_bytes_v1(worker_pairs: usize) -> usize {
    worker_pairs
        .div_ceil(WORD_BITS)
        .saturating_mul(size_of::<AuthorityAtomic<Maintenance, AtomicU64>>())
        .saturating_add(size_of::<DeadlineUpdateSharedV1>())
        .saturating_add(worker_pairs.saturating_mul(size_of::<usize>()))
}

struct DeadlineUpdateSharedV1 {
    dirty_words: Box<[AuthorityAtomic<Maintenance, AtomicU64>]>,
    dirty_summary: AuthorityAtomic<Maintenance, AtomicU64>,
    wake: super::PendingControlWakeProducerV1,
}

#[must_use]
pub(crate) struct MaintenanceDeadlineInvalidationRegistryV1 {
    shared: Arc<DeadlineUpdateSharedV1>,
    flow_count: usize,
}

#[must_use]
pub(crate) struct MaintenanceDeadlineInvalidationProducerV1 {
    shared: Arc<DeadlineUpdateSharedV1>,
    indices: Box<[usize]>,
}

#[must_use]
pub(crate) struct MaintenanceDeadlineUpdateConsumerV1 {
    shared: Arc<DeadlineUpdateSharedV1>,
    flow_count: usize,
}

#[derive(Clone, Copy)]
#[must_use]
pub(crate) struct MaintenanceDeadlineUpdateBatchV1 {
    words: [u64; MAX_DIRTY_WORDS],
    flow_count: usize,
}

fn maintenance_deadline_invalidations_inner_v1(
    flow_count: usize,
    wake: &super::PendingControlWakeProducerV1,
) -> Result<
    (
        MaintenanceDeadlineInvalidationRegistryV1,
        MaintenanceDeadlineUpdateConsumerV1,
    ),
    RuntimeFailure,
> {
    if !(1..=MAX_WORKER_PAIRS).contains(&flow_count) {
        return Err(RuntimeFailure::fatal_static(
            "maintenance deadline update flow count is out of range",
        ));
    }
    let word_count = flow_count.div_ceil(WORD_BITS);
    let dirty_words = (0..word_count)
        .map(|_| AuthorityAtomic::new_u64(0, MaintenanceDeadlineIndex))
        .collect::<Vec<_>>()
        .into_boxed_slice();
    let shared = Arc::new(DeadlineUpdateSharedV1 {
        dirty_words,
        dirty_summary: AuthorityAtomic::new_u64(0, MaintenanceDeadlineIndex),
        wake: wake.clone_for_transfer(),
    });
    Ok((
        MaintenanceDeadlineInvalidationRegistryV1 {
            shared: clone_shared_owner(&shared),
            flow_count,
        },
        MaintenanceDeadlineUpdateConsumerV1 { shared, flow_count },
    ))
}

pub(crate) fn maintenance_deadline_invalidations_from_workspace_v1(
    flow_count: RuntimeWorkspaceCapacityV1,
    wake: &super::PendingControlWakeProducerV1,
) -> Result<
    (
        MaintenanceDeadlineInvalidationRegistryV1,
        MaintenanceDeadlineUpdateConsumerV1,
    ),
    RuntimeFailure,
> {
    maintenance_deadline_invalidations_inner_v1(flow_count.get(), wake)
}

#[cfg(test)]
pub(crate) fn maintenance_deadline_invalidations_v1(
    flow_count: usize,
    wake: &super::PendingControlWakeProducerV1,
) -> Result<
    (
        MaintenanceDeadlineInvalidationRegistryV1,
        MaintenanceDeadlineUpdateConsumerV1,
    ),
    RuntimeFailure,
> {
    maintenance_deadline_invalidations_inner_v1(flow_count, wake)
}

impl MaintenanceDeadlineInvalidationRegistryV1 {
    pub(crate) fn producer_for_indices(
        &self,
        indices: impl IntoIterator<Item = usize>,
    ) -> Result<MaintenanceDeadlineInvalidationProducerV1, RuntimeFailure> {
        let indices = indices.into_iter().collect::<Vec<_>>().into_boxed_slice();
        if indices.is_empty() || indices.iter().any(|index| *index >= self.flow_count) {
            return Err(RuntimeFailure::fatal_static(
                "maintenance deadline producer has an invalid flow identity",
            ));
        }
        Ok(MaintenanceDeadlineInvalidationProducerV1 {
            shared: clone_shared_owner(&self.shared),
            indices,
        })
    }
}

impl MaintenanceDeadlineInvalidationProducerV1 {
    #[track_caller]
    pub(crate) fn publish(&self) {
        for &index in &self.indices {
            let word_index = index / WORD_BITS;
            let bit = 1_u64 << (index % WORD_BITS);
            self.shared.dirty_words[word_index].fetch_or(bit, Ordering::Release);
            self.shared
                .dirty_summary
                .fetch_or(1_u64 << word_index, Ordering::Release);
        }
        self.shared.wake.notify();
    }
}

impl MaintenanceDeadlineUpdateConsumerV1 {
    pub(crate) fn drain(&self) -> MaintenanceDeadlineUpdateBatchV1 {
        let mut words = [0_u64; MAX_DIRTY_WORDS];
        let summary = take_bits(&self.shared.dirty_summary);
        let mut pending_words = summary;
        while pending_words != 0 {
            let word_index = pending_words.trailing_zeros() as usize;
            pending_words &= pending_words - 1;
            words[word_index] = take_bits(&self.shared.dirty_words[word_index]);
        }
        MaintenanceDeadlineUpdateBatchV1 {
            words,
            flow_count: self.flow_count,
        }
    }
}

impl MaintenanceDeadlineUpdateBatchV1 {
    pub(crate) fn is_empty(&self) -> bool {
        self.words.iter().all(|word| *word == 0)
    }

    pub(crate) fn indices(self) -> impl Iterator<Item = usize> {
        self.words
            .into_iter()
            .enumerate()
            .flat_map(move |(word_index, mut word)| {
                std::iter::from_fn(move || {
                    if word == 0 {
                        return None;
                    }
                    let bit = word.trailing_zeros() as usize;
                    word &= word - 1;
                    let index = word_index * WORD_BITS + bit;
                    (index < self.flow_count).then_some(index)
                })
            })
    }
}

fn take_bits(bits: &AuthorityAtomic<Maintenance, AtomicU64>) -> u64 {
    let mut observed = bits.load(Ordering::Acquire);
    loop {
        if observed == 0 {
            return 0;
        }
        match bits.compare_exchange(observed, 0, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return observed,
            Err(current) => observed = current,
        }
    }
}
