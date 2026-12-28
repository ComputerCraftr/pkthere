use crate::app_runtime::ControlDeadlineWorkspaceDimensionV1;
use crate::atomic_core::MonotonicDeadlineV1;
use crate::atomic_core::SystemMonotonicClockV1;
use crate::cli::MAX_WORKER_PAIRS;
use crate::control_plane::deadline_updates::MaintenanceDeadlineUpdateBatchV1;
use crate::control_plane::lifecycle::watchdog_deadline_for_flow_v1;
use crate::flow_state::FlowRuntimeStateV1;
use crate::runtime_support::RuntimeFailure;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use std::cmp::Ordering;
use std::sync::Arc;
use std::time::Instant;

const WORD_BITS: usize = u64::BITS as usize;
const DEADLINE_WORDS: usize = MAX_WORKER_PAIRS.div_ceil(WORD_BITS);
const HEAP_ENTRIES_PER_FLOW: usize = 8;

/// Heap payload bytes, using the same private types allocated by the constructor.
pub(crate) const fn control_deadline_workspace_bytes_v1(flow_slots: usize) -> Option<usize> {
    if flow_slots == 0 || flow_slots > MAX_WORKER_PAIRS {
        return None;
    }
    let Some(heap_slots) = flow_slots.checked_mul(HEAP_ENTRIES_PER_FLOW) else {
        return None;
    };
    let Some(heap_bytes) = heap_slots.checked_mul(size_of::<Option<DeadlineEntryV1>>()) else {
        return None;
    };
    let Some(record_bytes) = flow_slots.checked_mul(size_of::<FlowDeadlineRecordV1>()) else {
        return None;
    };
    heap_bytes.checked_add(record_bytes)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DeadlineReasonV1 {
    Maintenance,
    Watchdog,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
struct DeadlineEntryV1 {
    flow: usize,
    reason: DeadlineReasonV1,
    deadline: Instant,
    generation: u64,
}

impl Ord for DeadlineEntryV1 {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .deadline
            .cmp(&self.deadline)
            .then_with(|| other.flow.cmp(&self.flow))
            .then_with(|| (other.reason as u8).cmp(&(self.reason as u8)))
            .then_with(|| other.generation.cmp(&self.generation))
    }
}

impl PartialOrd for DeadlineEntryV1 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Copy)]
struct FlowDeadlineRecordV1 {
    maintenance: Option<Instant>,
    maintenance_generation: u64,
    watchdog: Option<Instant>,
    watchdog_generation: u64,
}

#[must_use]
pub(super) struct ControlDeadlineIndexV1 {
    heap: FixedDeadlineHeapV1,
    records: Box<[FlowDeadlineRecordV1]>,
    heap_limit: usize,
}

#[must_use]
struct FixedDeadlineHeapV1 {
    entries: Box<[Option<DeadlineEntryV1>]>,
    len: usize,
}

impl FixedDeadlineHeapV1 {
    fn new(capacity: usize) -> Self {
        Self {
            entries: vec![None; capacity].into_boxed_slice(),
            len: 0,
        }
    }

    fn len(&self) -> usize {
        self.len
    }

    #[cfg(test)]
    fn capacity(&self) -> usize {
        self.entries.len()
    }

    fn clear(&mut self) {
        for slot in &mut self.entries[..self.len] {
            *slot = None;
        }
        self.len = 0;
    }

    fn push(&mut self, entry: DeadlineEntryV1) -> Result<(), RuntimeFailure> {
        if self.len >= self.entries.len() {
            return Err(RuntimeFailure::fatal_static(
                "fixed control deadline heap exhausted",
            ));
        }
        let mut position = self.len;
        self.entries[position] = Some(entry);
        self.len += 1;
        while position != 0 {
            let parent = (position - 1) / 2;
            if self.entry(parent) >= self.entry(position) {
                break;
            }
            self.entries.swap(parent, position);
            position = parent;
        }
        Ok(())
    }

    fn peek(&self) -> Option<&DeadlineEntryV1> {
        self.entries.first().and_then(Option::as_ref)
    }

    fn pop(&mut self) -> Option<DeadlineEntryV1> {
        if self.len == 0 {
            return None;
        }
        let root = self.entries[0].take();
        self.len -= 1;
        if self.len != 0 {
            self.entries[0] = self.entries[self.len].take();
            let mut position = 0;
            loop {
                let left = position * 2 + 1;
                if left >= self.len {
                    break;
                }
                let right = left + 1;
                let child = if right < self.len && self.entry(right) > self.entry(left) {
                    right
                } else {
                    left
                };
                if self.entry(position) >= self.entry(child) {
                    break;
                }
                self.entries.swap(position, child);
                position = child;
            }
        }
        root
    }

    fn entry(&self, position: usize) -> DeadlineEntryV1 {
        self.entries[position].unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("fixed control deadline heap lost an occupied slot")
        })
    }
}

#[derive(Clone, Copy)]
#[must_use]
pub(super) struct DueControlDeadlinesV1 {
    maintenance: [u64; DEADLINE_WORDS],
    watchdog: [u64; DEADLINE_WORDS],
    flow_count: usize,
}

impl ControlDeadlineIndexV1 {
    pub(super) fn from_workspace(
        dimension: ControlDeadlineWorkspaceDimensionV1,
        actual_flow_slots: usize,
    ) -> Result<Self, RuntimeFailure> {
        let flow_count = dimension.into_flow_slots();
        if flow_count != actual_flow_slots
            || control_deadline_workspace_bytes_v1(flow_count).is_none()
        {
            return Err(RuntimeFailure::fatal_static(
                "control deadline index differs from its checked workspace shape",
            ));
        }
        let heap_limit = flow_count
            .checked_mul(HEAP_ENTRIES_PER_FLOW)
            .ok_or_else(|| {
                RuntimeFailure::fatal_static("control deadline index capacity overflowed")
            })?;
        Ok(Self {
            heap: FixedDeadlineHeapV1::new(heap_limit),
            records: vec![
                FlowDeadlineRecordV1 {
                    maintenance: None,
                    maintenance_generation: 0,
                    watchdog: None,
                    watchdog_generation: 0,
                };
                flow_count
            ]
            .into_boxed_slice(),
            heap_limit,
        })
    }

    pub(super) fn refresh_all(
        &mut self,
        flows: &[Arc<FlowRuntimeStateV1>],
        retries: &[Option<MonotonicDeadlineV1<SystemMonotonicClockV1>>],
        cfg: &crate::RuntimeConfig,
    ) -> Result<(), RuntimeFailure> {
        for index in 0..self.records.len() {
            self.refresh_flow(index, flows, retries, cfg)?;
        }
        Ok(())
    }

    pub(super) fn apply_updates(
        &mut self,
        updates: MaintenanceDeadlineUpdateBatchV1,
        flows: &[Arc<FlowRuntimeStateV1>],
        retries: &[Option<MonotonicDeadlineV1<SystemMonotonicClockV1>>],
        cfg: &crate::RuntimeConfig,
    ) -> Result<(), RuntimeFailure> {
        for index in updates.indices() {
            self.refresh_flow(index, flows, retries, cfg)?;
        }
        Ok(())
    }

    pub(super) fn refresh_due(
        &mut self,
        due: DueControlDeadlinesV1,
        flows: &[Arc<FlowRuntimeStateV1>],
        retries: &[Option<MonotonicDeadlineV1<SystemMonotonicClockV1>>],
        cfg: &crate::RuntimeConfig,
    ) -> Result<(), RuntimeFailure> {
        let mut combined = due.maintenance;
        for (combined, watchdog) in combined.iter_mut().zip(due.watchdog) {
            *combined |= watchdog;
        }
        for index in bit_indices(combined, due.flow_count) {
            self.refresh_flow(index, flows, retries, cfg)?;
        }
        Ok(())
    }

    fn refresh_flow(
        &mut self,
        index: usize,
        flows: &[Arc<FlowRuntimeStateV1>],
        retries: &[Option<MonotonicDeadlineV1<SystemMonotonicClockV1>>],
        cfg: &crate::RuntimeConfig,
    ) -> Result<(), RuntimeFailure> {
        if self.heap.len().saturating_add(2) > self.heap_limit {
            self.rebuild()?;
        }
        let flow = flows.get(index).ok_or_else(|| {
            RuntimeFailure::fatal_static("control deadline update referenced an unknown flow")
        })?;
        let retry = retries.get(index).ok_or_else(|| {
            RuntimeFailure::fatal_static("control deadline retry index disagrees with flows")
        })?;
        let maintenance = if let Some(retry) = retry {
            Some(retry.instant())
        } else {
            flow.control_plane_maintenance_deadline().map_err(|_| {
                RuntimeFailure::fatal_static(
                    "control-plane maintenance deadline could not be repaired",
                )
            })?
        };
        let watchdog = watchdog_deadline_for_flow_v1(flow, cfg)?;
        let record = &mut self.records[index];
        record.maintenance_generation =
            record
                .maintenance_generation
                .checked_add(1)
                .ok_or_else(|| {
                    RuntimeFailure::fatal_static("maintenance deadline generation exhausted")
                })?;
        record.maintenance = maintenance;
        if let Some(deadline) = maintenance {
            self.heap.push(DeadlineEntryV1 {
                flow: index,
                reason: DeadlineReasonV1::Maintenance,
                deadline,
                generation: record.maintenance_generation,
            })?;
        }
        record.watchdog_generation =
            record.watchdog_generation.checked_add(1).ok_or_else(|| {
                RuntimeFailure::fatal_static("watchdog deadline generation exhausted")
            })?;
        record.watchdog = watchdog;
        if let Some(deadline) = watchdog {
            self.heap.push(DeadlineEntryV1 {
                flow: index,
                reason: DeadlineReasonV1::Watchdog,
                deadline,
                generation: record.watchdog_generation,
            })?;
        }
        Ok(())
    }

    pub(super) fn take_due(&mut self, now: Instant) -> DueControlDeadlinesV1 {
        let mut due = DueControlDeadlinesV1 {
            maintenance: [0; DEADLINE_WORDS],
            watchdog: [0; DEADLINE_WORDS],
            flow_count: self.records.len(),
        };
        loop {
            self.discard_stale();
            let Some(entry) = self.heap.peek().copied() else {
                break;
            };
            if entry.deadline > now {
                break;
            }
            let Some(entry) = self.heap.pop() else {
                fatal_invariant_or_shutdown_static("control deadline heap lost its due root")
            };
            let words = match entry.reason {
                DeadlineReasonV1::Maintenance => &mut due.maintenance,
                DeadlineReasonV1::Watchdog => &mut due.watchdog,
            };
            words[entry.flow / WORD_BITS] |= 1_u64 << (entry.flow % WORD_BITS);
        }
        due
    }

    pub(super) fn next_deadline(&mut self) -> Option<Instant> {
        self.discard_stale();
        self.heap.peek().map(|entry| entry.deadline)
    }

    fn discard_stale(&mut self) {
        while self
            .heap
            .peek()
            .is_some_and(|entry| !self.is_current(*entry))
        {
            if self.heap.pop().is_none() {
                fatal_invariant_or_shutdown_static("control deadline heap lost its stale root");
            }
        }
    }

    fn is_current(&self, entry: DeadlineEntryV1) -> bool {
        self.records
            .get(entry.flow)
            .is_some_and(|record| match entry.reason {
                DeadlineReasonV1::Maintenance => {
                    record.maintenance_generation == entry.generation
                        && record.maintenance == Some(entry.deadline)
                }
                DeadlineReasonV1::Watchdog => {
                    record.watchdog_generation == entry.generation
                        && record.watchdog == Some(entry.deadline)
                }
            })
    }

    fn rebuild(&mut self) -> Result<(), RuntimeFailure> {
        self.heap.clear();
        for (flow, record) in self.records.iter().copied().enumerate() {
            if let Some(deadline) = record.maintenance {
                self.heap.push(DeadlineEntryV1 {
                    flow,
                    reason: DeadlineReasonV1::Maintenance,
                    deadline,
                    generation: record.maintenance_generation,
                })?;
            }
            if let Some(deadline) = record.watchdog {
                self.heap.push(DeadlineEntryV1 {
                    flow,
                    reason: DeadlineReasonV1::Watchdog,
                    deadline,
                    generation: record.watchdog_generation,
                })?;
            }
        }
        Ok(())
    }
}

impl DueControlDeadlinesV1 {
    #[cfg(test)]
    pub(super) fn for_test(flow: usize, maintenance: bool, watchdog: bool) -> Self {
        let mut due = Self {
            maintenance: [0; DEADLINE_WORDS],
            watchdog: [0; DEADLINE_WORDS],
            flow_count: flow + 1,
        };
        if maintenance {
            due.maintenance[flow / WORD_BITS] |= 1_u64 << (flow % WORD_BITS);
        }
        if watchdog {
            due.watchdog[flow / WORD_BITS] |= 1_u64 << (flow % WORD_BITS);
        }
        due
    }

    pub(super) fn maintenance_indices(self) -> impl Iterator<Item = usize> {
        bit_indices(self.maintenance, self.flow_count)
    }

    pub(super) fn watchdog_indices(self) -> impl Iterator<Item = usize> {
        bit_indices(self.watchdog, self.flow_count)
    }

    pub(super) fn has_watchdog(self) -> bool {
        self.watchdog.iter().any(|word| *word != 0)
    }
}

fn bit_indices(words: [u64; DEADLINE_WORDS], flow_count: usize) -> impl Iterator<Item = usize> {
    words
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
                (index < flow_count).then_some(index)
            })
        })
}

#[cfg(all(test, not(loom), not(miri)))]
mod allocation_tests {
    use super::{
        ControlDeadlineIndexV1, DeadlineEntryV1, DeadlineReasonV1, FixedDeadlineHeapV1,
        control_deadline_workspace_bytes_v1,
    };
    use crate::allocation_test_support::{count_allocation_bytes, count_allocations};
    use crate::app_runtime::ControlDeadlineWorkspaceDimensionV1;
    use crate::atomic_core::{MonotonicDeadlineV1, SystemMonotonicClockV1};
    use crate::cli::{IcmpReplyIdRequest, MAX_WORKER_PAIRS};
    use crate::flow_state::FlowRuntimeStateV1;
    use crate::worker_support::admission_test_support::test_config;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    fn entry(base: Instant, offset: u64, flow: usize) -> DeadlineEntryV1 {
        DeadlineEntryV1 {
            flow,
            reason: DeadlineReasonV1::Maintenance,
            deadline: base + Duration::from_millis(offset),
            generation: 1,
        }
    }

    #[test]
    #[doc = "pkthere-evidence|control-deadline-fixed-heap-no-growth|CONTROL-DEADLINE-INDEX-001|production-core|native|control_plane::deadline_index::allocation_tests::fixed_deadline_heap_fill_order_and_exhaustion_allocate_nothing"]
    #[doc = "pkthere-allocation-supplement|control-deadline-fixed-heap-v1"]
    fn fixed_deadline_heap_fill_order_and_exhaustion_allocate_nothing() {
        let base = Instant::now();
        let mut heap = FixedDeadlineHeapV1::new(4);
        assert_eq!(heap.capacity(), 4);

        let ((), allocations) = count_allocations(|| {
            heap.push(entry(base, 40, 0)).expect("first deadline");
            heap.push(entry(base, 10, 1)).expect("second deadline");
            heap.push(entry(base, 30, 2)).expect("third deadline");
            heap.push(entry(base, 20, 3)).expect("fourth deadline");
            assert!(heap.push(entry(base, 50, 4)).is_err());

            for expected in [10, 20, 30, 40] {
                let popped = heap.pop().expect("occupied deadline heap");
                assert_eq!(popped.deadline, base + Duration::from_millis(expected));
            }
            assert!(heap.pop().is_none());
        });
        assert_eq!(allocations, 0);
    }

    #[test]
    #[doc = "pkthere-evidence|planned-control-deadline-byte-equality|RUNTIME-WORKSPACE-PLAN-001|production-core|native|control_plane::deadline_index::allocation_tests::consumed_deadline_dimension_matches_actual_allocation_bytes"]
    fn consumed_deadline_dimension_matches_actual_allocation_bytes() {
        for slots in [1, 3, MAX_WORKER_PAIRS] {
            let (index, actual_bytes) = count_allocation_bytes(|| {
                ControlDeadlineIndexV1::from_workspace(
                    ControlDeadlineWorkspaceDimensionV1::for_test(slots),
                    slots,
                )
                .expect("planned deadline index")
            });
            assert_eq!(
                actual_bytes,
                control_deadline_workspace_bytes_v1(slots).unwrap()
            );
            assert_eq!(index.records.len(), slots);
            assert_eq!(index.heap.capacity(), slots * super::HEAP_ENTRIES_PER_FLOW);
        }
    }

    #[test]
    #[doc = "pkthere-allocation-supplement|control-deadline-invalid-shape-v1"]
    fn invalid_deadline_shape_rejects_before_any_allocation() {
        for (planned, actual) in [
            (0, 0),
            (1, 2),
            (MAX_WORKER_PAIRS + 1, MAX_WORKER_PAIRS + 1),
            (usize::MAX, usize::MAX),
        ] {
            let (result, allocations) = count_allocations(|| {
                ControlDeadlineIndexV1::from_workspace(
                    ControlDeadlineWorkspaceDimensionV1::for_test(planned),
                    actual,
                )
            });
            assert!(result.is_err());
            assert_eq!(allocations, 0);
        }
        assert_eq!(control_deadline_workspace_bytes_v1(usize::MAX), None);
    }

    #[test]
    #[doc = "pkthere-evidence|planned-control-deadline-refresh-no-growth|RUNTIME-WORKSPACE-PLAN-001|production-core|native|control_plane::deadline_index::allocation_tests::planned_index_refresh_rebuild_and_due_extraction_do_not_allocate"]
    #[doc = "pkthere-allocation-supplement|planned-control-deadline-refresh-v1"]
    fn planned_index_refresh_rebuild_and_due_extraction_do_not_allocate() {
        let flows = [Arc::new(FlowRuntimeStateV1::new())];
        let cfg = test_config(IcmpReplyIdRequest::Default);
        let future = MonotonicDeadlineV1::after(SystemMonotonicClockV1, Duration::from_secs(60));
        let future_instant = future.instant();
        let retries = [Some(future)];
        let index = ControlDeadlineIndexV1::from_workspace(
            ControlDeadlineWorkspaceDimensionV1::for_test(1),
            flows.len(),
        )
        .unwrap();
        let slots = index.heap.entries.as_ptr();
        let records = index.records.as_ptr();
        let ((), allocations) = count_allocations(|| {
            // This move is the serving handoff of already allocated storage.
            let mut serving = index;
            for _ in 0..64 {
                serving.refresh_all(&flows, &retries, &cfg).unwrap();
            }
            assert_eq!(serving.next_deadline(), Some(future_instant));
            serving.rebuild().unwrap();
            let due = serving.take_due(future_instant);
            assert!(due.maintenance_indices().eq([0]));
            serving.refresh_due(due, &flows, &retries, &cfg).unwrap();
            assert_eq!(serving.heap.entries.as_ptr(), slots);
            assert_eq!(serving.records.as_ptr(), records);
        });
        assert_eq!(allocations, 0);
    }
}
