//! Receive-announced, ABA-safe ordered sample publication.

use crate::authority::AtomicProtocolId::StatsReceiveFrontier;
use crate::authority::AuthorityAtomic;
use crate::authority::ReviewedSynchronizationOwnerV1;
use crate::authority::clone_shared_owner;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::runtime_fatal_emergency_failure_code;
use crate::authority::tags::StatsPublication;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::stats::{STATS_LATENCY_QUEUE_CAPACITY_V1, StatsLatencyCompletionPermitV1};
use std::mem::{ManuallyDrop, MaybeUninit};

mod anchor_return;
use anchor_return::{install_anchor, reclaim_idle_anchors, return_anchor, take_anchor};

use crate::atomic_core::{MonotonicClockV1, StatsFrontierAtomicV1, stats_frontier_atomic_v1};
#[cfg(all(loom, test))]
use loom::cell::UnsafeCell;
#[cfg(all(loom, test))]
use loom::sync::Arc;
#[cfg(all(loom, test))]
use loom::sync::atomic::{AtomicBool, Ordering};
#[cfg(not(all(loom, test)))]
use std::cell::UnsafeCell;
#[cfg(not(all(loom, test)))]
use std::sync::Arc;
#[cfg(not(all(loom, test)))]
use std::sync::atomic::{AtomicBool, Ordering};

const STATE_BITS: u32 = 4;
const BASE_STATE_MASK: u64 = (1 << (STATE_BITS - 1)) - 1;
const CERTIFIED: u64 = 1 << (STATE_BITS - 1);
const FREE: u64 = 0;
const RESERVED: u64 = 1;
const RECEIVED: u64 = 2;
const COMPLETE: u64 = 3;
const EXCLUDED: u64 = 4;
const MAX_SEQUENCE: u64 = u64::MAX >> STATE_BITS;

#[cfg(test)]
std::thread_local! {
    static TEST_FRONTIER_ABANDONMENTS: std::cell::Cell<[u64; 5]> = const { std::cell::Cell::new([0; 5]) };
}

fn record_frontier_abandonment(kind: usize) {
    #[cfg(test)]
    TEST_FRONTIER_ABANDONMENTS.with(|counts| {
        let mut next = counts.get();
        next[kind] = next[kind].saturating_add(1);
        counts.set(next);
    });
    #[cfg(not(test))]
    latch_emergency_failure_code(runtime_fatal_emergency_failure_code(
        24 + kind.to_le_bytes()[0],
    ));
}

#[cfg(test)]
fn reset_frontier_abandonments_for_test() {
    TEST_FRONTIER_ABANDONMENTS.with(|counts| counts.set([0; 5]));
}

#[cfg(test)]
fn frontier_abandonments_for_test() -> [u64; 5] {
    TEST_FRONTIER_ABANDONMENTS.with(std::cell::Cell::get)
}

#[cfg(all(loom, test))]
type StatsFrontierFlagV1 = AtomicBool;
#[cfg(not(all(loom, test)))]
type StatsFrontierFlagV1 = AuthorityAtomic<StatsPublication, AtomicBool>;

#[cfg(all(loom, test))]
fn stats_frontier_flag(value: bool) -> StatsFrontierFlagV1 {
    AtomicBool::new(value)
}

#[cfg(not(all(loom, test)))]
fn stats_frontier_flag(value: bool) -> StatsFrontierFlagV1 {
    AuthorityAtomic::new_bool(value, StatsReceiveFrontier)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub(crate) struct OrderedLatencySampleV1<Timestamp> {
    pub(crate) received_at: Timestamp,
    pub(crate) producer: usize,
    pub(crate) local_sequence: u64,
    pub(crate) c2u: bool,
    pub(crate) latency_ns: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub(crate) enum OrderedFrontierV1<Timestamp> {
    Idle,
    Reserved,
    Received {
        received_at: Timestamp,
        producer: usize,
        local_sequence: u64,
    },
    Complete(OrderedLatencySampleV1<Timestamp>),
}

/// Temporal evidence minted by the consumer's clock sample immediately
/// before the same-lane certification RMW.
///
/// The lane identity is retained so this evidence cannot be mistaken for a
/// certificate from another producer or physical-slot generation.
#[derive(Debug, Eq, PartialEq)]
#[must_use = "an idle-frontier certificate must participate in merge eligibility"]
pub(crate) struct IdleFrontierCertificateV1<Timestamp> {
    certified_before: Timestamp,
    producer: usize,
    local_sequence: u64,
}

impl<Timestamp: Copy> IdleFrontierCertificateV1<Timestamp> {
    pub(crate) const fn certified_before(&self) -> Timestamp {
        self.certified_before
    }
}

#[derive(Debug, Eq, PartialEq)]
#[must_use = "a certified frontier observation must update the ordered merge"]
pub(crate) struct CertifiedFrontierObservationV1<Timestamp> {
    frontier: OrderedFrontierV1<Timestamp>,
    idle_certificate: Option<IdleFrontierCertificateV1<Timestamp>>,
}

impl<Timestamp: Copy> CertifiedFrontierObservationV1<Timestamp> {
    pub(crate) const fn into_parts(
        self,
    ) -> (
        OrderedFrontierV1<Timestamp>,
        Option<IdleFrontierCertificateV1<Timestamp>>,
    ) {
        (self.frontier, self.idle_certificate)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OrderedFrontierErrorV1 {
    Full,
    SequenceExhausted,
    Corrupted,
}

/// Packet-bound latency completion that can only be minted with the private
/// statistics-recorder permit after the receive timestamp is consumed.
#[must_use = "packet-bound latency evidence must complete its exact receive frontier"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct StatsLatencyCompletionEvidenceV1<const N: usize = STATS_LATENCY_QUEUE_CAPACITY_V1>
{
    received: ReceivedFrontierPacketV1<std::time::Instant, N>,
    c2u: bool,
    latency_ns: u64,
}

impl<const N: usize> StatsLatencyCompletionEvidenceV1<N> {
    pub(crate) fn terminalize(self) {
        if self
            .received
            .complete_fields(self.c2u, self.latency_ns)
            .is_err()
        {
            fatal_invariant_or_shutdown_static("stats receive completion frontier is corrupted");
        }
    }

    pub(crate) fn from_recorder(
        permit: StatsLatencyCompletionPermitV1,
        received: ReceivedFrontierPacketV1<std::time::Instant, N>,
        c2u: bool,
        latency_ns: u64,
    ) -> Self {
        permit.consume();
        Self {
            received,
            c2u,
            latency_ns,
        }
    }

    #[cfg(all(test, loom))]
    pub(crate) fn modeled(
        received: ReceivedFrontierPacketV1<std::time::Instant, N>,
        c2u: bool,
        latency_ns: u64,
    ) -> Self {
        Self {
            received,
            c2u,
            latency_ns,
        }
    }
}

struct OrderedLatencyCompletionV1 {
    latency_ns: u64,
    c2u: bool,
}

// SAFETY: `identity` is the sole ownership word for both cells. RESERVED owns
// timestamp initialization, RECEIVED owns completion initialization, and an
// Acquire observation of COMPLETE grants the consumer immutable read access
// until it Release-publishes the next free ABA generation.
struct OrderedLatencySlotV1<Timestamp, const N: usize> {
    identity: StatsFrontierAtomicV1,
    received_at: UnsafeCell<MaybeUninit<Timestamp>>,
    completion: UnsafeCell<OrderedLatencyCompletionV1>,
    returned_anchor: UnsafeCell<Option<ManuallyDrop<Arc<OrderedLatencyCoreV1<Timestamp, N>>>>>,
}

impl<Timestamp, const N: usize> ReviewedSynchronizationOwnerV1
    for OrderedLatencySlotV1<Timestamp, N>
{
}

pub(crate) struct OrderedLatencyCoreV1<Timestamp, const N: usize> {
    slots: [OrderedLatencySlotV1<Timestamp, N>; N],
    producer: usize,
    producer_open: StatsFrontierFlagV1,
    consumer_open: StatsFrontierFlagV1,
    producer_alive: StatsFrontierFlagV1,
    consumer_alive: StatsFrontierFlagV1,
    terminal_roles_remaining: StatsFrontierAtomicV1,
    consumer_sequence: StatsFrontierAtomicV1,
}

pub(crate) const fn ordered_latency_workspace_bytes_v1<Timestamp, const N: usize>() -> usize {
    std::mem::size_of::<OrderedLatencyCoreV1<Timestamp, N>>()
        .saturating_add(std::mem::size_of::<OrderedLatencyCoreOwnerV1<Timestamp, N>>())
        .saturating_add(std::mem::size_of::<OrderedLatencyProducerV1<Timestamp, N>>())
        .saturating_add(std::mem::size_of::<OrderedLatencyConsumerV1<Timestamp, N>>())
}

#[must_use = "ordered-latency core ownership must remain alive until endpoint teardown"]
pub(crate) struct OrderedLatencyCoreOwnerV1<Timestamp, const N: usize> {
    core: Option<ManuallyDrop<Arc<OrderedLatencyCoreV1<Timestamp, N>>>>,
}

impl<Timestamp, const N: usize> ReviewedSynchronizationOwnerV1
    for OrderedLatencyCoreV1<Timestamp, N>
{
}

// SAFETY: the packed state grants payload write ownership to the unique
// reservation token and read ownership to the unique consumer.
unsafe impl<Timestamp: Send, const N: usize> Send for OrderedLatencyCoreV1<Timestamp, N> {}
// SAFETY: payload access is published and retired by Acquire/Release state
// transitions; no shared reference exposes the UnsafeCell directly.
unsafe impl<Timestamp: Send, const N: usize> Sync for OrderedLatencyCoreV1<Timestamp, N> {}

#[must_use = "ordered-latency producer ownership must be sealed explicitly"]
pub(crate) struct OrderedLatencyProducerV1<Timestamp, const N: usize> {
    core: ManuallyDrop<Arc<OrderedLatencyCoreV1<Timestamp, N>>>,
    next_sequence: u64,
    open: bool,
    armed: bool,
}

#[must_use = "ordered-latency consumer ownership must reach terminal drain"]
pub(crate) struct OrderedLatencyConsumerV1<Timestamp, const N: usize> {
    core: ManuallyDrop<Arc<OrderedLatencyCoreV1<Timestamp, N>>>,
    next_sequence: u64,
    open: bool,
    armed: bool,
}

#[must_use = "a receive-frontier reservation must be canceled or advanced to received"]
pub(crate) struct ReceiveFrontierReservationV1<Timestamp: Copy, const N: usize> {
    anchor: Option<ManuallyDrop<Arc<OrderedLatencyCoreV1<Timestamp, N>>>>,
    sequence: u64,
    terminal: bool,
}

#[must_use = "a received frontier packet must be completed or explicitly excluded"]
pub(crate) struct ReceivedFrontierPacketV1<Timestamp: Copy, const N: usize> {
    anchor: Option<ManuallyDrop<Arc<OrderedLatencyCoreV1<Timestamp, N>>>>,
    sequence: u64,
    received_at: Timestamp,
    terminal: bool,
}

fn retained_core<Timestamp, const N: usize>(
    core: &Arc<OrderedLatencyCoreV1<Timestamp, N>>,
) -> &OrderedLatencyCoreV1<Timestamp, N> {
    core.as_ref()
}

#[must_use]
pub(crate) struct OrderedLatencyFrontierV1<Timestamp, const N: usize> {
    owner: OrderedLatencyCoreOwnerV1<Timestamp, N>,
    producer: OrderedLatencyProducerV1<Timestamp, N>,
    consumer: OrderedLatencyConsumerV1<Timestamp, N>,
}

impl<Timestamp, const N: usize> OrderedLatencyFrontierV1<Timestamp, N> {
    pub(crate) fn into_parts(
        self,
    ) -> (
        OrderedLatencyCoreOwnerV1<Timestamp, N>,
        OrderedLatencyProducerV1<Timestamp, N>,
        OrderedLatencyConsumerV1<Timestamp, N>,
    ) {
        (self.owner, self.producer, self.consumer)
    }
}

#[cfg(not(all(loom, test)))]
fn clone_frontier_anchor<T>(owner: &Arc<T>) -> Arc<T> {
    clone_shared_owner(owner)
}

#[cfg(all(loom, test))]
fn clone_frontier_anchor<T>(owner: &Arc<T>) -> Arc<T> {
    Arc::clone(owner)
}

pub(crate) fn ordered_latency_frontier_v1<Timestamp: Copy + Send, const N: usize>(
    producer: usize,
) -> Result<OrderedLatencyFrontierV1<Timestamp, N>, OrderedFrontierErrorV1> {
    if N == 0 || u64::try_from(N).is_err() {
        return Err(OrderedFrontierErrorV1::Corrupted);
    }
    let core = Arc::new(OrderedLatencyCoreV1 {
        slots: std::array::from_fn(|index| OrderedLatencySlotV1 {
            identity: stats_frontier_atomic_v1(identity(index as u64, FREE)),
            received_at: UnsafeCell::new(MaybeUninit::uninit()),
            completion: UnsafeCell::new(OrderedLatencyCompletionV1 {
                latency_ns: 0,
                c2u: false,
            }),
            returned_anchor: UnsafeCell::new(None),
        }),
        producer,
        producer_open: stats_frontier_flag(true),
        consumer_open: stats_frontier_flag(true),
        producer_alive: stats_frontier_flag(true),
        consumer_alive: stats_frontier_flag(true),
        terminal_roles_remaining: stats_frontier_atomic_v1(3),
        consumer_sequence: stats_frontier_atomic_v1(0),
    });
    for slot in &core.slots {
        install_anchor(slot, ManuallyDrop::new(clone_frontier_anchor(&core)))?;
    }
    Ok(OrderedLatencyFrontierV1 {
        owner: OrderedLatencyCoreOwnerV1 {
            core: Some(ManuallyDrop::new(clone_frontier_anchor(&core))),
        },
        producer: OrderedLatencyProducerV1 {
            core: ManuallyDrop::new(clone_frontier_anchor(&core)),
            next_sequence: 0,
            open: true,
            armed: true,
        },
        consumer: OrderedLatencyConsumerV1 {
            core: ManuallyDrop::new(core),
            next_sequence: 0,
            open: true,
            armed: true,
        },
    })
}

impl<Timestamp, const N: usize> Drop for OrderedLatencyCoreOwnerV1<Timestamp, N> {
    #[doc = "pkthere-allocation-owner|allocation-drop-atomic-core-ordered-receive-frontier-orderedlatencycoreowner-drop|drop"]
    fn drop(&mut self) {
        if self.core.is_some() {
            record_frontier_abandonment(0);
        }
    }
}

impl<Timestamp, const N: usize> OrderedLatencyCoreOwnerV1<Timestamp, N> {
    pub(crate) fn terminal_release(mut self) {
        let core = self.core.as_deref().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("ordered-latency core owner lost its exact anchor")
        });
        reclaim_idle_anchors(core);
        let anchor = self.core.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("ordered-latency core owner lost its exact anchor")
        });
        drop(ManuallyDrop::into_inner(anchor));
    }
}

impl<Timestamp: Copy, const N: usize> OrderedLatencyProducerV1<Timestamp, N> {
    pub(crate) fn reserve(
        &mut self,
    ) -> Result<ReceiveFrontierReservationV1<Timestamp, N>, OrderedFrontierErrorV1> {
        if !self.open {
            return Err(OrderedFrontierErrorV1::Corrupted);
        }
        if self.next_sequence > MAX_SEQUENCE {
            return Err(OrderedFrontierErrorV1::SequenceExhausted);
        }
        let sequence = self.next_sequence;
        let slot = slot(retained_core(&self.core), sequence)?;
        let mut observed = slot.identity.load(Ordering::Acquire);
        let mut reserved = false;
        for _ in 0..2 {
            match reservation_state::<N>(observed, sequence)? {
                FREE => {}
                RESERVED | RECEIVED | COMPLETE | EXCLUDED => {
                    return Err(OrderedFrontierErrorV1::Full);
                }
                _ => return Err(OrderedFrontierErrorV1::Corrupted),
            }
            // A certificate describes only the temporal point at which the
            // consumer observed this generation idle. Reservation begins a
            // new receive obligation and must atomically invalidate it.
            let desired = identity(sequence, RESERVED);
            match slot.identity.compare_exchange(
                observed,
                desired,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    reserved = true;
                    break;
                }
                Err(current) => observed = current,
            }
        }
        if !reserved {
            return Err(OrderedFrontierErrorV1::Corrupted);
        }
        self.next_sequence = sequence
            .checked_add(1)
            .ok_or(OrderedFrontierErrorV1::SequenceExhausted)?;
        let anchor = take_anchor(slot)?;
        Ok(ReceiveFrontierReservationV1 {
            anchor: Some(anchor),
            sequence,
            terminal: false,
        })
    }

    pub(crate) fn receive_succeeded(
        &mut self,
        mut reservation: ReceiveFrontierReservationV1<Timestamp, N>,
        received_at: Timestamp,
    ) -> Result<ReceivedFrontierPacketV1<Timestamp, N>, OrderedFrontierErrorV1> {
        self.validate_token_anchor(reservation.anchor.as_ref())?;
        let slot = slot(retained_core(&self.core), reservation.sequence)?;
        write_received(slot, received_at);
        transition(slot, reservation.sequence, RESERVED, RECEIVED)?;
        reservation.terminal = true;
        let anchor = reservation
            .anchor
            .take()
            .ok_or(OrderedFrontierErrorV1::Corrupted)?;
        Ok(ReceivedFrontierPacketV1 {
            anchor: Some(anchor),
            sequence: reservation.sequence,
            received_at,
            terminal: false,
        })
    }

    fn validate_token_anchor(
        &self,
        anchor: Option<&ManuallyDrop<Arc<OrderedLatencyCoreV1<Timestamp, N>>>>,
    ) -> Result<(), OrderedFrontierErrorV1> {
        anchor
            .is_some_and(|anchor| Arc::ptr_eq(&self.core, anchor))
            .then_some(())
            .ok_or(OrderedFrontierErrorV1::Corrupted)
    }

    pub(crate) fn service_pressure_reached(&self, threshold: u64) -> bool {
        self.next_sequence
            .saturating_sub(self.core.consumer_sequence.load(Ordering::Acquire))
            >= threshold
    }

    pub(crate) fn terminal_release(mut self) {
        if self.open {
            self.core.producer_open.store(false, Ordering::Release);
            self.open = false;
        }
        self.core.producer_alive.store(false, Ordering::Release);
        reclaim_idle_anchors(&self.core);
        self.armed = false;
        // SAFETY: the consuming producer terminal owns this one exact anchor.
        unsafe { ManuallyDrop::drop(&mut self.core) };
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    pub(crate) fn complete_modeled<Timestamp: Copy, const N: usize>(
        frontier: &mut super::OrderedLatencyProducerV1<Timestamp, N>,
        received: super::ReceivedFrontierPacketV1<Timestamp, N>,
        c2u: bool,
        latency_ns: u64,
    ) -> Result<(), super::OrderedFrontierErrorV1> {
        frontier.validate_token_anchor(received.anchor.as_ref())?;
        received.complete_fields(c2u, latency_ns)
    }
}

impl<Timestamp, const N: usize> Drop for OrderedLatencyProducerV1<Timestamp, N> {
    #[doc = "pkthere-allocation-owner|allocation-drop-atomic-core-ordered-receive-frontier-orderedlatencyproducer-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            record_frontier_abandonment(1);
        }
    }
}

impl<Timestamp: Copy, const N: usize> Drop for ReceiveFrontierReservationV1<Timestamp, N> {
    #[doc = "pkthere-allocation-owner|allocation-drop-atomic-core-ordered-receive-frontier-receivefrontierreservation-drop|drop"]
    fn drop(&mut self) {
        if !self.terminal {
            record_frontier_abandonment(2);
        }
    }
}

impl<Timestamp: Copy, const N: usize> ReceiveFrontierReservationV1<Timestamp, N> {
    pub(crate) fn cancel(self) {
        if self.cancel_fields().is_err() {
            fatal_invariant_or_shutdown_static(
                "stats receive reservation cancellation is corrupted",
            );
        }
    }

    fn cancel_fields(mut self) -> Result<(), OrderedFrontierErrorV1> {
        return_anchor(
            self.anchor
                .take()
                .ok_or(OrderedFrontierErrorV1::Corrupted)?,
            self.sequence,
            RESERVED,
            EXCLUDED,
        )?;
        self.terminal = true;
        Ok(())
    }
}

impl<Timestamp: Copy, const N: usize> ReceivedFrontierPacketV1<Timestamp, N> {
    pub(crate) fn exclude(self) {
        if self.exclude_fields().is_err() {
            fatal_invariant_or_shutdown_static("stats receive exclusion frontier is corrupted");
        }
    }

    fn exclude_fields(mut self) -> Result<(), OrderedFrontierErrorV1> {
        return_anchor(
            self.anchor
                .take()
                .ok_or(OrderedFrontierErrorV1::Corrupted)?,
            self.sequence,
            RECEIVED,
            EXCLUDED,
        )?;
        self.terminal = true;
        Ok(())
    }

    fn complete_fields(mut self, c2u: bool, latency_ns: u64) -> Result<(), OrderedFrontierErrorV1> {
        let anchor = self
            .anchor
            .as_ref()
            .ok_or(OrderedFrontierErrorV1::Corrupted)?;
        let slot = slot(retained_core(anchor), self.sequence)?;
        if state(slot.identity.load(Ordering::Acquire), self.sequence)? != RECEIVED {
            return Err(OrderedFrontierErrorV1::Corrupted);
        }
        write_completion(slot, c2u, latency_ns);
        return_anchor(
            self.anchor
                .take()
                .ok_or(OrderedFrontierErrorV1::Corrupted)?,
            self.sequence,
            RECEIVED,
            COMPLETE,
        )?;
        self.terminal = true;
        Ok(())
    }

    pub(crate) const fn received_at(&self) -> Timestamp {
        self.received_at
    }
}

impl<Timestamp: Copy, const N: usize> Drop for ReceivedFrontierPacketV1<Timestamp, N> {
    #[doc = "pkthere-allocation-owner|allocation-drop-atomic-core-ordered-receive-frontier-receivedfrontierpacket-drop|drop"]
    fn drop(&mut self) {
        if !self.terminal {
            record_frontier_abandonment(3);
        }
    }
}

impl<Timestamp: Copy, const N: usize> OrderedLatencyConsumerV1<Timestamp, N> {
    #[cfg(all(loom, test))]
    pub(crate) fn identity_for_test(&self) -> u64 {
        slot(self.core.as_ref(), self.next_sequence)
            .map(|slot| slot.identity.load(Ordering::Acquire))
            .unwrap_or(u64::MAX)
    }

    /// Samples the monotonic clock before the same-lane RMW and returns both
    /// facts as one sealed observation. This ordering is the proof that a
    /// later reservation cannot mint a receive timestamp before an idle
    /// certificate used by the tournament merge.
    pub(crate) fn certified_frontier<Clock>(
        &mut self,
        clock: &Clock,
    ) -> Result<CertifiedFrontierObservationV1<Timestamp>, OrderedFrontierErrorV1>
    where
        Clock: MonotonicClockV1<Instant = Timestamp>,
    {
        let certified_before = clock.sample();
        let frontier = self.frontier()?;
        let idle_certificate =
            matches!(frontier, OrderedFrontierV1::Idle).then_some(IdleFrontierCertificateV1 {
                certified_before,
                producer: self.core.producer,
                local_sequence: self.next_sequence,
            });
        Ok(CertifiedFrontierObservationV1 {
            frontier,
            idle_certificate,
        })
    }

    fn frontier(&mut self) -> Result<OrderedFrontierV1<Timestamp>, OrderedFrontierErrorV1> {
        if !self.open {
            return Err(OrderedFrontierErrorV1::Corrupted);
        }
        loop {
            let sequence = self.next_sequence;
            if sequence > MAX_SEQUENCE {
                return Err(OrderedFrontierErrorV1::SequenceExhausted);
            }
            let core = retained_core(&self.core);
            let slot = slot(core, sequence)?;
            let observed = synchronize_frontier(slot, sequence)?;
            if state(observed, sequence)? == EXCLUDED {
                self.next_sequence = release_slot::<Timestamp, N>(slot, sequence)?;
                core.consumer_sequence
                    .store(self.next_sequence, Ordering::Release);
                continue;
            }
            return frontier_from_observed(slot, core.producer, sequence, observed);
        }
    }

    pub(crate) fn pop_complete(
        &mut self,
    ) -> Result<OrderedLatencySampleV1<Timestamp>, OrderedFrontierErrorV1> {
        if !self.open {
            return Err(OrderedFrontierErrorV1::Corrupted);
        }
        let sequence = self.next_sequence;
        if sequence > MAX_SEQUENCE {
            return Err(OrderedFrontierErrorV1::SequenceExhausted);
        }
        let core = retained_core(&self.core);
        let slot = slot(core, sequence)?;
        if state(slot.identity.load(Ordering::Acquire), sequence)? != COMPLETE {
            return Err(OrderedFrontierErrorV1::Corrupted);
        }
        let sample = read_complete(slot, core.producer, sequence);
        self.next_sequence = release_slot::<Timestamp, N>(slot, sequence)?;
        core.consumer_sequence
            .store(self.next_sequence, Ordering::Release);
        Ok(sample)
    }

    pub(crate) fn terminal_release(mut self) {
        if self.open {
            self.core.consumer_open.store(false, Ordering::Release);
            self.open = false;
        }
        self.core.consumer_alive.store(false, Ordering::Release);
        reclaim_idle_anchors(&self.core);
        self.armed = false;
        // SAFETY: the consuming consumer terminal owns this one exact anchor.
        unsafe { ManuallyDrop::drop(&mut self.core) };
    }
}

impl<Timestamp, const N: usize> Drop for OrderedLatencyConsumerV1<Timestamp, N> {
    #[doc = "pkthere-allocation-owner|allocation-drop-atomic-core-ordered-receive-frontier-orderedlatencyconsumer-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            record_frontier_abandonment(4);
        }
    }
}

fn frontier_from_observed<Timestamp: Copy, const N: usize>(
    slot: &OrderedLatencySlotV1<Timestamp, N>,
    producer: usize,
    sequence: u64,
    observed: u64,
) -> Result<OrderedFrontierV1<Timestamp>, OrderedFrontierErrorV1> {
    match state(observed, sequence)? {
        FREE => Ok(OrderedFrontierV1::Idle),
        RESERVED => Ok(OrderedFrontierV1::Reserved),
        RECEIVED => Ok(OrderedFrontierV1::Received {
            received_at: read_received(slot),
            producer,
            local_sequence: sequence,
        }),
        COMPLETE => Ok(OrderedFrontierV1::Complete(read_complete(
            slot, producer, sequence,
        ))),
        _ => Err(OrderedFrontierErrorV1::Corrupted),
    }
}

fn synchronize_frontier<Timestamp, const N: usize>(
    slot: &OrderedLatencySlotV1<Timestamp, N>,
    sequence: u64,
) -> Result<u64, OrderedFrontierErrorV1> {
    let observed = slot.identity.load(Ordering::Acquire);
    if state(observed, sequence)? != FREE {
        return Ok(observed);
    }
    // Merge eligibility based on an idle producer requires a fresh same-lane
    // RMW. A sticky bit from an earlier scan cannot certify an observation
    // after a later reservation. Reservation clears CERTIFIED, and this RMW
    // is ordered with that CAS on the same identity word: it either observes
    // the live obligation or establishes a new temporal certificate before a
    // future reservation/receive can begin.
    Ok(slot.identity.fetch_or(CERTIFIED, Ordering::AcqRel))
}

fn release_slot<Timestamp, const N: usize>(
    slot: &OrderedLatencySlotV1<Timestamp, N>,
    sequence: u64,
) -> Result<u64, OrderedFrontierErrorV1> {
    let next_sequence = sequence
        .checked_add(1)
        .ok_or(OrderedFrontierErrorV1::SequenceExhausted)?;
    let reuse_sequence = sequence
        .checked_add(u64::try_from(N).map_err(|_| OrderedFrontierErrorV1::Corrupted)?)
        .ok_or(OrderedFrontierErrorV1::SequenceExhausted)?;
    if reuse_sequence <= MAX_SEQUENCE {
        slot.identity
            .store(identity(reuse_sequence, FREE), Ordering::Release);
    }
    Ok(next_sequence)
}

fn identity(sequence: u64, state: u64) -> u64 {
    (sequence << STATE_BITS) | state
}

fn state(identity_value: u64, sequence: u64) -> Result<u64, OrderedFrontierErrorV1> {
    if identity_value >> STATE_BITS != sequence {
        return Err(OrderedFrontierErrorV1::Corrupted);
    }
    Ok(identity_value & BASE_STATE_MASK)
}

fn reservation_state<const N: usize>(
    identity_value: u64,
    sequence: u64,
) -> Result<u64, OrderedFrontierErrorV1> {
    let observed_sequence = identity_value >> STATE_BITS;
    if observed_sequence == sequence {
        return Ok(identity_value & BASE_STATE_MASK);
    }
    let capacity = u64::try_from(N).map_err(|_| OrderedFrontierErrorV1::Corrupted)?;
    if observed_sequence.checked_add(capacity) == Some(sequence) {
        let occupied = identity_value & BASE_STATE_MASK;
        if occupied != FREE {
            return Ok(occupied);
        }
    }
    Err(OrderedFrontierErrorV1::Corrupted)
}

fn slot<Timestamp, const N: usize>(
    core: &OrderedLatencyCoreV1<Timestamp, N>,
    sequence: u64,
) -> Result<&OrderedLatencySlotV1<Timestamp, N>, OrderedFrontierErrorV1> {
    let index =
        usize::try_from(sequence % N as u64).map_err(|_| OrderedFrontierErrorV1::Corrupted)?;
    core.slots
        .get(index)
        .ok_or(OrderedFrontierErrorV1::Corrupted)
}

fn transition<Timestamp, const N: usize>(
    slot: &OrderedLatencySlotV1<Timestamp, N>,
    sequence: u64,
    from: u64,
    to: u64,
) -> Result<(), OrderedFrontierErrorV1> {
    let mut observed = slot.identity.load(Ordering::Acquire);
    for _ in 0..2 {
        if state(observed, sequence)? != from {
            return Err(OrderedFrontierErrorV1::Corrupted);
        }
        let desired = identity(sequence, to) | (observed & CERTIFIED);
        match slot
            .identity
            .compare_exchange(observed, desired, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => return Ok(()),
            Err(current) => observed = current,
        }
    }
    Err(OrderedFrontierErrorV1::Corrupted)
}

#[cfg(not(all(loom, test)))]
fn write_received<Timestamp: Copy, const N: usize>(
    slot: &OrderedLatencySlotV1<Timestamp, N>,
    received_at: Timestamp,
) {
    // SAFETY: RESERVED grants the unique producer token write ownership and
    // the Release state publication follows this initialization.
    unsafe { (*slot.received_at.get()).write(received_at) };
}

#[cfg(all(loom, test))]
fn write_received<Timestamp: Copy, const N: usize>(
    slot: &OrderedLatencySlotV1<Timestamp, N>,
    received_at: Timestamp,
) {
    slot.received_at.with_mut(|timestamp| {
        // SAFETY: RESERVED grants the modeled producer write ownership.
        unsafe { (*timestamp).write(received_at) };
    });
}

#[cfg(not(all(loom, test)))]
fn write_completion<Timestamp, const N: usize>(
    slot: &OrderedLatencySlotV1<Timestamp, N>,
    c2u: bool,
    latency_ns: u64,
) {
    // SAFETY: RECEIVED grants the unique received token completion-write
    // ownership and COMPLETE is Release-published after both fields are set.
    unsafe {
        (*slot.completion.get()).c2u = c2u;
        (*slot.completion.get()).latency_ns = latency_ns;
    }
}

#[cfg(all(loom, test))]
fn write_completion<Timestamp, const N: usize>(
    slot: &OrderedLatencySlotV1<Timestamp, N>,
    c2u: bool,
    latency_ns: u64,
) {
    slot.completion.with_mut(|completion| {
        // SAFETY: RECEIVED grants the modeled completion-write ownership.
        unsafe {
            (*completion).c2u = c2u;
            (*completion).latency_ns = latency_ns;
        }
    });
}

#[cfg(not(all(loom, test)))]
fn read_received<Timestamp: Copy, const N: usize>(
    slot: &OrderedLatencySlotV1<Timestamp, N>,
) -> Timestamp {
    // SAFETY: an Acquire observation of RECEIVED/COMPLETE makes initialization
    // visible and the consumer cannot release the slot during this read.
    unsafe { (*slot.received_at.get()).assume_init() }
}

#[cfg(all(loom, test))]
fn read_received<Timestamp: Copy, const N: usize>(
    slot: &OrderedLatencySlotV1<Timestamp, N>,
) -> Timestamp {
    slot.received_at.with(|timestamp| {
        // SAFETY: the modeled Acquire state makes timestamp initialization visible.
        unsafe { (*timestamp).assume_init() }
    })
}

fn read_complete<Timestamp: Copy, const N: usize>(
    slot: &OrderedLatencySlotV1<Timestamp, N>,
    producer: usize,
    sequence: u64,
) -> OrderedLatencySampleV1<Timestamp> {
    #[cfg(not(all(loom, test)))]
    // SAFETY: COMPLETE grants the unique consumer immutable read ownership;
    // the producer cannot reuse this physical slot until Release retirement.
    unsafe {
        let completion = &*slot.completion.get();
        OrderedLatencySampleV1 {
            received_at: (*slot.received_at.get()).assume_init(),
            producer,
            local_sequence: sequence,
            c2u: completion.c2u,
            latency_ns: completion.latency_ns,
        }
    }
    #[cfg(all(loom, test))]
    slot.completion.with(|completion| {
        // SAFETY: COMPLETE grants the modeled consumer read ownership.
        unsafe {
            let completion = &*completion;
            OrderedLatencySampleV1 {
                received_at: slot
                    .received_at
                    .with(|timestamp| (*timestamp).assume_init()),
                producer,
                local_sequence: sequence,
                c2u: completion.c2u,
                latency_ns: completion.latency_ns,
            }
        }
    })
}

#[cfg(test)]
mod tests;
#[cfg(all(loom, test))]
pub(crate) use tests::{
    frontier_with_post_rmw_certificate_for_negative_control,
    frontier_without_certification_for_negative_control,
};
