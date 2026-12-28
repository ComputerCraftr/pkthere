//! The reservation generation owns its preallocated lifetime-anchor mailbox.

use super::{
    Arc, BASE_STATE_MASK, OrderedFrontierErrorV1, OrderedLatencyCoreV1, OrderedLatencySlotV1,
    Ordering, RECEIVED, RESERVED, slot, state, transition,
};
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use std::mem::ManuallyDrop;

pub(super) fn install_anchor<Timestamp, const N: usize>(
    slot: &OrderedLatencySlotV1<Timestamp, N>,
    anchor: ManuallyDrop<Arc<OrderedLatencyCoreV1<Timestamp, N>>>,
) -> Result<(), OrderedFrontierErrorV1> {
    #[cfg(not(all(loom, test)))]
    // SAFETY: bootstrap has exclusive unpublished access. During serving only
    // the unique RESERVED/RECEIVED token can return this generation's anchor;
    // it does so before publishing COMPLETE/EXCLUDED with Release ordering.
    unsafe {
        let destination = &mut *slot.returned_anchor.get();
        if destination.is_some() {
            return Err(OrderedFrontierErrorV1::Corrupted);
        }
        *destination = Some(anchor);
        Ok(())
    }
    #[cfg(all(loom, test))]
    slot.returned_anchor.with_mut(|destination| {
        // SAFETY: the modeled slot state grants the same unique mailbox owner.
        unsafe {
            if (*destination).is_some() {
                return Err(OrderedFrontierErrorV1::Corrupted);
            }
            *destination = Some(anchor);
        }
        Ok(())
    })
}

pub(super) fn take_anchor<Timestamp, const N: usize>(
    slot: &OrderedLatencySlotV1<Timestamp, N>,
) -> Result<ManuallyDrop<Arc<OrderedLatencyCoreV1<Timestamp, N>>>, OrderedFrontierErrorV1> {
    #[cfg(not(all(loom, test)))]
    // SAFETY: an Acquire reservation won the exact free generation. Prior
    // terminal publication returned its anchor before the consumer freed it.
    unsafe {
        (*slot.returned_anchor.get())
            .take()
            .ok_or(OrderedFrontierErrorV1::Corrupted)
    }
    #[cfg(all(loom, test))]
    slot.returned_anchor.with_mut(|anchor| {
        // SAFETY: modeled reservation or quiescent owner teardown is exclusive.
        unsafe { (*anchor).take().ok_or(OrderedFrontierErrorV1::Corrupted) }
    })
}

pub(super) fn return_anchor<Timestamp, const N: usize>(
    anchor: ManuallyDrop<Arc<OrderedLatencyCoreV1<Timestamp, N>>>,
    sequence: u64,
    from: u64,
    to: u64,
) -> Result<(), OrderedFrontierErrorV1> {
    let pointer = Arc::as_ptr(&anchor);
    // SAFETY: this scoped pointer denotes the exact allocation kept alive by
    // `anchor`. Moving that same strong owner into its own mailbox cannot
    // deallocate it. The owning endpoints/core retain independent anchors;
    // quiescent reclamation rejects outstanding RESERVED/RECEIVED tokens.
    // No pointer is stored or exposed, and no core access follows publication.
    let core = unsafe { &*pointer };
    let slot = slot(core, sequence)?;
    if state(slot.identity.load(Ordering::Acquire), sequence)? != from {
        return Err(OrderedFrontierErrorV1::Corrupted);
    }
    install_anchor(slot, anchor)?;
    transition(slot, sequence, from, to)
}

pub(super) fn reclaim_idle_anchors<Timestamp, const N: usize>(
    core: &Arc<OrderedLatencyCoreV1<Timestamp, N>>,
) {
    // Each of the three non-cloneable normal role terminals consumes one
    // lifetime claim. The final AcqRel RMW is the unique reclamation winner
    // and acquires all prior role terminals. Independent Boolean loads would
    // permit both last endpoints to observe stale "alive" and leak anchors.
    let mut remaining = core.terminal_roles_remaining.load(Ordering::Acquire);
    let mut won_final = false;
    for _ in 0..3 {
        if !(1..=3).contains(&remaining) {
            fatal_invariant_or_shutdown_static("ordered frontier repeated a role terminal");
        }
        match core.terminal_roles_remaining.compare_exchange(
            remaining,
            remaining - 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(1) => {
                won_final = true;
                break;
            }
            Ok(_) => return,
            Err(current) => remaining = current,
        }
    }
    if !won_final {
        fatal_invariant_or_shutdown_static("ordered frontier terminal claims did not converge");
    }
    for slot in &core.slots {
        if matches!(
            slot.identity.load(Ordering::Acquire) & BASE_STATE_MASK,
            RESERVED | RECEIVED
        ) {
            fatal_invariant_or_shutdown_static("ordered frontier teardown has a live packet token");
        }
    }
    // Endpoint terminals and terminal slot publications establish quiescence.
    // The owner passed by reference pins the allocation while self-anchors drop.
    for slot in &core.slots {
        let anchor = take_anchor(slot).unwrap_or_else(|_| {
            fatal_invariant_or_shutdown_static("ordered frontier teardown lost returned anchor")
        });
        drop(ManuallyDrop::into_inner(anchor));
    }
}
