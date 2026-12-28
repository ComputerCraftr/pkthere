//! Tournament merge for receive-announced worker latency frontiers.

use super::RuntimeFailure;
use crate::app_runtime::StatsCollectorDimensionV1;
use crate::atomic_core::{
    IdleFrontierCertificateV1, MonotonicClockV1, OrderedFrontierV1, OrderedLatencyConsumerV1,
    OrderedLatencySampleV1, SystemMonotonicClockV1,
};
use crate::stats::publication::STATS_LATENCY_QUEUE_CAPACITY;
use std::time::{Duration, Instant};

const NO_WINNER: usize = usize::MAX;

/// Fully allocated before any statistics thread starts. The aggregator can
/// only install these arrays, never derive a second capacity from endpoints.
#[doc = "pkthere-semantic-classification|registered-authority-owner"]
pub(super) struct StatsCollectorStorageV1<Timestamp: Copy + Ord = Instant> {
    pub(super) last_sequences: Box<[u64]>,
    frontiers: Box<[OrderedFrontierV1<Timestamp>]>,
    idle_certificates: Box<[Option<IdleFrontierCertificateV1<Timestamp>>]>,
    complete_tree: Box<[usize]>,
    received_tree: Box<[usize]>,
}

impl<Timestamp: Copy + Ord> StatsCollectorStorageV1<Timestamp> {
    pub(super) fn from_workspace(
        dimension: StatsCollectorDimensionV1,
    ) -> Result<Self, RuntimeFailure> {
        let (producers, nodes) = dimension.into_layout();
        let mut last_sequences = Vec::new();
        last_sequences.try_reserve_exact(producers).map_err(|_| {
            RuntimeFailure::fatal_static("planned stats sequence storage allocation failed")
        })?;
        last_sequences.resize(producers, 0);
        let mut frontiers = Vec::new();
        frontiers.try_reserve_exact(producers).map_err(|_| {
            RuntimeFailure::fatal_static("planned stats frontier storage allocation failed")
        })?;
        frontiers.resize(producers, OrderedFrontierV1::Idle);
        let mut idle_certificates = Vec::new();
        idle_certificates
            .try_reserve_exact(producers)
            .map_err(|_| {
                RuntimeFailure::fatal_static("planned stats certificate storage allocation failed")
            })?;
        for _ in 0..producers {
            idle_certificates.push(None);
        }
        let mut complete_tree = Vec::new();
        complete_tree.try_reserve_exact(nodes).map_err(|_| {
            RuntimeFailure::fatal_static("planned stats completion tournament allocation failed")
        })?;
        complete_tree.resize(nodes, NO_WINNER);
        let mut received_tree = Vec::new();
        received_tree.try_reserve_exact(nodes).map_err(|_| {
            RuntimeFailure::fatal_static("planned stats receive tournament allocation failed")
        })?;
        received_tree.resize(nodes, NO_WINNER);
        Ok(Self {
            last_sequences: last_sequences.into_boxed_slice(),
            frontiers: frontiers.into_boxed_slice(),
            idle_certificates: idle_certificates.into_boxed_slice(),
            complete_tree: complete_tree.into_boxed_slice(),
            received_tree: received_tree.into_boxed_slice(),
        })
    }
}

pub(super) const fn collector_workspace_bytes_v1(producers: usize) -> usize {
    let Some((count, nodes)) = StatsCollectorDimensionV1::layout_for_budget(producers) else {
        return usize::MAX;
    };
    count
        .saturating_mul(
            size_of::<u64>()
                .saturating_add(size_of::<OrderedFrontierV1<Instant>>())
                .saturating_add(size_of::<Option<IdleFrontierCertificateV1<Instant>>>()),
        )
        .saturating_add(nodes.saturating_mul(2).saturating_mul(size_of::<usize>()))
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[must_use = "ordered latency identity must participate in tournament ordering"]
#[doc = "pkthere-semantic-classification|authority-instance-identity"]
struct OrderedLatencyKeyV1<Timestamp> {
    received_at: Timestamp,
    producer: usize,
    local_sequence: u64,
}

#[must_use]
#[doc = "pkthere-semantic-classification|registered-authority-owner"]
pub(super) struct OrderedLatencyMergeV1<
    const N: usize = STATS_LATENCY_QUEUE_CAPACITY,
    Timestamp = Instant,
    Clock = SystemMonotonicClockV1,
> where
    Timestamp: Copy + Ord,
    Clock: MonotonicClockV1<Instant = Timestamp>,
{
    consumers: Box<[OrderedLatencyConsumerV1<Timestamp, N>]>,
    frontiers: Box<[OrderedFrontierV1<Timestamp>]>,
    idle_certificates: Box<[Option<IdleFrontierCertificateV1<Timestamp>>]>,
    complete_tree: Box<[usize]>,
    received_tree: Box<[usize]>,
    leaf_base: usize,
    reserved_count: usize,
    clock: Clock,
    #[cfg(test)]
    full_refreshes: usize,
    #[cfg(test)]
    incremental_refreshes: usize,
}

impl<const N: usize> OrderedLatencyMergeV1<N, Instant, SystemMonotonicClockV1> {
    #[cfg(test)]
    pub(super) fn new(
        consumers: Box<[OrderedLatencyConsumerV1<Instant, N>]>,
    ) -> Result<Self, RuntimeFailure> {
        Self::new_with_clock(consumers, SystemMonotonicClockV1)
    }
}

impl<const N: usize, Timestamp, Clock> OrderedLatencyMergeV1<N, Timestamp, Clock>
where
    Timestamp: Copy + Ord,
    Clock: MonotonicClockV1<Instant = Timestamp>,
{
    pub(super) fn validate_workspace(
        consumers: &[OrderedLatencyConsumerV1<Timestamp, N>],
        storage: &StatsCollectorStorageV1<Timestamp>,
    ) -> Result<(), RuntimeFailure> {
        if consumers.len() != storage.frontiers.len() {
            return Err(RuntimeFailure::fatal_static(
                "stats endpoints differ from planned collector",
            ));
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn new_with_clock(
        consumers: Box<[OrderedLatencyConsumerV1<Timestamp, N>]>,
        clock: Clock,
    ) -> Result<Self, RuntimeFailure> {
        let storage = StatsCollectorStorageV1::from_workspace(
            StatsCollectorDimensionV1::for_test(consumers.len()),
        )?;
        Self::from_workspace(consumers, storage, clock).map(|(_, merge)| merge)
    }

    #[cfg(test)]
    pub(super) fn from_workspace(
        consumers: Box<[OrderedLatencyConsumerV1<Timestamp, N>]>,
        storage: StatsCollectorStorageV1<Timestamp>,
        clock: Clock,
    ) -> Result<(Box<[u64]>, Self), RuntimeFailure> {
        Self::validate_workspace(&consumers, &storage)?;
        Ok(Self::from_validated_workspace(consumers, storage, clock))
    }

    pub(super) fn from_validated_workspace(
        consumers: Box<[OrderedLatencyConsumerV1<Timestamp, N>]>,
        storage: StatsCollectorStorageV1<Timestamp>,
        clock: Clock,
    ) -> (Box<[u64]>, Self) {
        let StatsCollectorStorageV1 {
            last_sequences,
            frontiers,
            idle_certificates,
            complete_tree,
            received_tree,
        } = storage;
        let leaf_base = complete_tree.len() / 2;
        (
            last_sequences,
            Self {
                consumers,
                frontiers,
                idle_certificates,
                complete_tree,
                received_tree,
                leaf_base,
                reserved_count: 0,
                clock,
                #[cfg(test)]
                full_refreshes: 0,
                #[cfg(test)]
                incremental_refreshes: 0,
            },
        )
    }

    pub(super) fn drain_available(
        &mut self,
        c2u_ewma_ns: &mut Option<f64>,
        u2c_ewma_ns: &mut Option<f64>,
    ) -> Result<(), RuntimeFailure> {
        let mut c2u_batch = ExactEwmaBatchV1 {
            value: *c2u_ewma_ns,
        };
        let mut u2c_batch = ExactEwmaBatchV1 {
            value: *u2c_ewma_ns,
        };
        // One full refresh establishes the wake/deadline frontier. Thereafter
        // only the consumed producer leaf changes, keeping ordered merge work
        // O(log W) per sample instead of rebuilding the tree per packet.
        #[cfg(test)]
        {
            self.full_refreshes += 1;
        }
        self.refresh_frontiers()?;
        loop {
            let winner = self.complete_tree[1];
            if winner == NO_WINNER || self.earlier_receive_is_outstanding(winner)? {
                c2u_batch.apply(c2u_ewma_ns);
                u2c_batch.apply(u2c_ewma_ns);
                return Ok(());
            }
            if !self.certify_idle_lanes_for(winner)? {
                c2u_batch.apply(c2u_ewma_ns);
                u2c_batch.apply(u2c_ewma_ns);
                return Ok(());
            }
            let sample = self.consumers[winner]
                .pop_complete()
                .map_err(|_| RuntimeFailure::fatal_static("ordered stats pop is corrupted"))?;
            if sample.c2u {
                c2u_batch.push(sample.latency_ns);
            } else {
                u2c_batch.push(sample.latency_ns);
            }
            #[cfg(test)]
            {
                self.incremental_refreshes += 1;
            }
            self.refresh_frontier(winner)?;
        }
    }

    pub(super) fn terminal_release(self) {
        for consumer in self.consumers {
            consumer.terminal_release();
        }
    }

    fn refresh_frontiers(&mut self) -> Result<(), RuntimeFailure> {
        for index in 0..self.consumers.len() {
            self.refresh_frontier(index)?;
        }
        Ok(())
    }

    fn refresh_frontier(&mut self, index: usize) -> Result<(), RuntimeFailure> {
        let previous = self.frontiers[index];
        let observation = self.consumers[index]
            .certified_frontier(&self.clock)
            .map_err(|_| RuntimeFailure::fatal_static("ordered stats frontier is corrupted"))?;
        let (current, idle_certificate) = observation.into_parts();
        if matches!(previous, OrderedFrontierV1::Reserved) {
            self.reserved_count = self.reserved_count.checked_sub(1).ok_or_else(|| {
                RuntimeFailure::fatal_static("ordered stats reservation count underflowed")
            })?;
        }
        if matches!(current, OrderedFrontierV1::Reserved) {
            self.reserved_count = self.reserved_count.checked_add(1).ok_or_else(|| {
                RuntimeFailure::fatal_static("ordered stats reservation count overflowed")
            })?;
        }
        self.idle_certificates[index] = idle_certificate;
        self.frontiers[index] = current;
        self.update_leaf(index)
    }

    /// Ensures every idle lane has a same-lane certificate newer than the
    /// selected receive. A sticky bit or an RMW that happened before this
    /// candidate existed cannot authorize emission.
    fn certify_idle_lanes_for(&mut self, winner: usize) -> Result<bool, RuntimeFailure> {
        let candidate = match self.frontiers[winner] {
            OrderedFrontierV1::Complete(sample) => sample,
            _ => {
                return Err(RuntimeFailure::fatal_static(
                    "ordered stats tournament selected an incomplete frontier",
                ));
            }
        };
        let mut changed = false;
        for index in 0..self.frontiers.len() {
            if !matches!(self.frontiers[index], OrderedFrontierV1::Idle) {
                continue;
            }
            if self.idle_certificates[index]
                .as_ref()
                .is_some_and(|certificate| candidate.received_at < certificate.certified_before())
            {
                continue;
            }
            self.refresh_frontier(index)?;
            changed = true;
            if !matches!(self.frontiers[index], OrderedFrontierV1::Idle) {
                return Ok(false);
            }
            let Some(certificate) = self.idle_certificates[index].as_ref() else {
                return Err(RuntimeFailure::fatal_static(
                    "idle stats frontier lost its temporal certificate",
                ));
            };
            if candidate.received_at >= certificate.certified_before() {
                // The modeled or production clock has not advanced far enough
                // to prove this candidate precedes a future receive. Return to
                // the deadline/wake owner instead of spinning or guessing.
                return Ok(false);
            }
        }
        Ok(!changed || self.complete_tree[1] == winner)
    }

    fn earlier_receive_is_outstanding(&self, winner: usize) -> Result<bool, RuntimeFailure> {
        let candidate = match self.frontiers[winner] {
            OrderedFrontierV1::Complete(sample) => sample,
            _ => {
                return Err(RuntimeFailure::fatal_static(
                    "ordered stats tournament selected an incomplete frontier",
                ));
            }
        };
        if self.reserved_count != 0 {
            return Ok(true);
        }
        let received = self.received_tree[1];
        if received == NO_WINNER {
            return Ok(false);
        }
        let received_key = received_key(self.frontiers[received])?;
        Ok(received_key < sample_key(candidate))
    }

    fn update_leaf(&mut self, index: usize) -> Result<(), RuntimeFailure> {
        let mut node = self.leaf_base + index;
        self.complete_tree[node] =
            if matches!(self.frontiers[index], OrderedFrontierV1::Complete(_)) {
                index
            } else {
                NO_WINNER
            };
        self.received_tree[node] =
            if matches!(self.frontiers[index], OrderedFrontierV1::Received { .. }) {
                index
            } else {
                NO_WINNER
            };
        while node > 1 {
            node /= 2;
            self.complete_tree[node] = self.better_complete(
                self.complete_tree[node * 2],
                self.complete_tree[node * 2 + 1],
            )?;
            self.received_tree[node] = self.better_received(
                self.received_tree[node * 2],
                self.received_tree[node * 2 + 1],
            )?;
        }
        Ok(())
    }

    fn better_complete(&self, left: usize, right: usize) -> Result<usize, RuntimeFailure> {
        match (left, right) {
            (NO_WINNER, other) | (other, NO_WINNER) => Ok(other),
            (left, right) => {
                let left_key = complete_key(self.frontiers[left])?;
                let right_key = complete_key(self.frontiers[right])?;
                Ok(if left_key <= right_key { left } else { right })
            }
        }
    }

    fn better_received(&self, left: usize, right: usize) -> Result<usize, RuntimeFailure> {
        match (left, right) {
            (NO_WINNER, other) | (other, NO_WINNER) => Ok(other),
            (left, right) => Ok(
                if received_key(self.frontiers[left])? <= received_key(self.frontiers[right])? {
                    left
                } else {
                    right
                },
            ),
        }
    }

    #[cfg(test)]
    pub(super) const fn refresh_counts_for_test(&self) -> (usize, usize) {
        (self.full_refreshes, self.incremental_refreshes)
    }
}

#[must_use]
struct ExactEwmaBatchV1 {
    value: Option<f64>,
}

impl ExactEwmaBatchV1 {
    fn push(&mut self, latency_ns: u64) {
        let sample = latency_ns as f64;
        let beta = super::EWMA_LN_BETA.exp();
        // Evaluate the actual ordered recurrence once per retained sample.
        // Regrouping it into an affine tail changed floating-point rounding
        // with consumer batch boundaries (especially after a long stall).
        self.value = Some(self.value.map_or(sample, |previous| {
            beta.mul_add(previous, (1.0 - beta) * sample)
        }));
    }

    fn apply(self, state: &mut Option<f64>) {
        *state = self.value;
    }
}

fn complete_key<Timestamp: Copy + Ord>(
    frontier: OrderedFrontierV1<Timestamp>,
) -> Result<OrderedLatencyKeyV1<Timestamp>, RuntimeFailure> {
    match frontier {
        OrderedFrontierV1::Complete(sample) => Ok(sample_key(sample)),
        _ => Err(RuntimeFailure::fatal_static(
            "ordered stats tournament leaf is incomplete",
        )),
    }
}

fn sample_key<Timestamp: Copy + Ord>(
    sample: OrderedLatencySampleV1<Timestamp>,
) -> OrderedLatencyKeyV1<Timestamp> {
    OrderedLatencyKeyV1 {
        received_at: sample.received_at,
        producer: sample.producer,
        local_sequence: sample.local_sequence,
    }
}

fn received_key<Timestamp: Copy + Ord>(
    frontier: OrderedFrontierV1<Timestamp>,
) -> Result<OrderedLatencyKeyV1<Timestamp>, RuntimeFailure> {
    match frontier {
        OrderedFrontierV1::Received {
            received_at,
            producer,
            local_sequence,
        } => Ok(OrderedLatencyKeyV1 {
            received_at,
            producer,
            local_sequence,
        }),
        _ => Err(RuntimeFailure::fatal_static(
            "ordered stats received-tree leaf is not a receive frontier",
        )),
    }
}

pub(super) fn rounded_ewma(state: Option<f64>) -> u64 {
    let value = state.unwrap_or(0.0);
    if !value.is_finite() || value <= 0.0 {
        0
    } else if value >= u64::MAX as f64 {
        u64::MAX
    } else {
        Duration::try_from_secs_f64(value.round()).map_or(u64::MAX, |duration| duration.as_secs())
    }
}

#[cfg(test)]
mod tests;
