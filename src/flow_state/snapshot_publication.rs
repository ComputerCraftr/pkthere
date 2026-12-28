use super::{
    ClientFlowTransactionV1, FlowAdmissionSnapshot, FlowTopologyError, FlowTopologyReadPermitV1,
};
use crate::atomic_core::AtomicU64Value;
use crate::authority::AtomicProtocolId::FlowSnapshotPublication;
use crate::authority::AuthorityAtomic;
use crate::authority::ReviewedSynchronizationOwnerV1;
use crate::authority::tags::FlowWrite;
use std::cell::UnsafeCell;
use std::marker::PhantomData;
use std::ops::Deref;
use std::sync::atomic::AtomicU64;

const SNAPSHOT_SLOT_BIT: u64 = 1_u64 << (u64::BITS - 1);
const SNAPSHOT_GENERATION_MASK: u64 = !SNAPSHOT_SLOT_BIT;

pub(super) trait SnapshotSlotV1<T> {
    fn replace(&self, value: T);
}

// SAFETY: only the closed-and-drained writer mutates the inactive slot, while
// a generation-bound read permit keeps the published slot immutable.
struct ProductionSnapshotSlotV1<T>(UnsafeCell<T>);

impl<T> ReviewedSynchronizationOwnerV1 for ProductionSnapshotSlotV1<T> {}

impl<T> ProductionSnapshotSlotV1<T> {
    const fn new(value: T) -> Self {
        Self(UnsafeCell::new(value))
    }

    fn borrow(&self) -> &T {
        // SAFETY: a matching flow-read permit prevents the unique writer from
        // selecting this slot for reuse for the lifetime of the returned view.
        unsafe { &*self.0.get() }
    }
}

impl<T> SnapshotSlotV1<T> for ProductionSnapshotSlotV1<T> {
    fn replace(&self, value: T) {
        // SAFETY: publication is available only to the closed-and-drained
        // writer, which has exclusive ownership of the inactive slot.
        unsafe { *self.0.get() = value };
    }
}

// SAFETY: shared access is assigned by the generational gate and packed
// publication identity. The writer accesses only a drained inactive slot.
unsafe impl<T: Send + Sync> Sync for ProductionSnapshotSlotV1<T> {}

/// The actual packed two-slot publication algorithm used by production and
/// Loom. Generation and selected slot have one Release linearization store.
pub(super) struct PackedSnapshotPublicationCoreV1<Identity, Slot, Snapshot> {
    pub(super) identity: Identity,
    pub(super) slots: [Slot; 2],
    pub(super) _snapshot: PhantomData<fn() -> Snapshot>,
}

impl<Identity, Slot, Snapshot> PackedSnapshotPublicationCoreV1<Identity, Slot, Snapshot>
where
    Identity: AtomicU64Value,
    Slot: SnapshotSlotV1<Snapshot>,
{
    pub(super) fn selected_slot(&self, generation: u64) -> Result<usize, FlowTopologyError> {
        let identity = self.identity.load_acquire();
        if identity & SNAPSHOT_GENERATION_MASK != generation {
            return Err(FlowTopologyError::Busy);
        }
        Ok(usize::from(identity & SNAPSHOT_SLOT_BIT != 0))
    }

    pub(super) fn publish_drained(
        &self,
        generation: u64,
        snapshot: Snapshot,
    ) -> Result<(), FlowTopologyError> {
        if generation > SNAPSHOT_GENERATION_MASK {
            return Err(FlowTopologyError::EpochExhausted);
        }
        let current = self.identity.load_acquire();
        let next_slot = usize::from(current & SNAPSHOT_SLOT_BIT == 0);
        self.slots[next_slot].replace(snapshot);
        let slot_word = if next_slot == 1 { SNAPSHOT_SLOT_BIT } else { 0 };
        self.identity.store_release(generation | slot_word);
        Ok(())
    }
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(super) mod loom_test_support {
    use super::{
        AtomicU64Value, FlowTopologyError, PackedSnapshotPublicationCoreV1,
        SNAPSHOT_GENERATION_MASK, SNAPSHOT_SLOT_BIT, SnapshotSlotV1,
    };

    pub(in crate::net::flow_state) fn publish_identity_before_slot<Identity, Slot, Snapshot>(
        core: &PackedSnapshotPublicationCoreV1<Identity, Slot, Snapshot>,
        generation: u64,
        snapshot: Snapshot,
    ) -> Result<(), FlowTopologyError>
    where
        Identity: AtomicU64Value,
        Slot: SnapshotSlotV1<Snapshot>,
    {
        if generation > SNAPSHOT_GENERATION_MASK {
            return Err(FlowTopologyError::EpochExhausted);
        }
        let current = core.identity.load_acquire();
        let next_slot = usize::from(current & SNAPSHOT_SLOT_BIT == 0);
        let slot_word = if next_slot == 1 { SNAPSHOT_SLOT_BIT } else { 0 };
        core.identity.store_release(generation | slot_word);
        loom::thread::yield_now();
        core.slots[next_slot].replace(snapshot);
        Ok(())
    }
}

type ProductionIdentity = AuthorityAtomic<FlowWrite, AtomicU64>;

/// Two-slot immutable publication owned by the flow gate writer.
pub(crate) struct FlowSnapshotPublicationV1 {
    core: PackedSnapshotPublicationCoreV1<
        ProductionIdentity,
        ProductionSnapshotSlotV1<FlowAdmissionSnapshot>,
        FlowAdmissionSnapshot,
    >,
}

/// A snapshot borrow that cannot outlive the flow-read permit that admitted it.
#[must_use]
pub(crate) struct FlowSnapshotViewV1<'permit> {
    snapshot: &'permit FlowAdmissionSnapshot,
    generation: u64,
    _permit: PhantomData<&'permit FlowTopologyReadPermitV1<'permit>>,
}

impl FlowSnapshotPublicationV1 {
    pub(crate) fn new(initial: FlowAdmissionSnapshot) -> Self {
        let alternate = duplicate_snapshot(&initial);
        Self {
            core: PackedSnapshotPublicationCoreV1 {
                identity: ProductionIdentity::new_u64(0, FlowSnapshotPublication),
                slots: [
                    ProductionSnapshotSlotV1::new(initial),
                    ProductionSnapshotSlotV1::new(alternate),
                ],
                _snapshot: PhantomData,
            },
        }
    }

    pub(crate) fn view<'permit>(
        &'permit self,
        permit: &'permit FlowTopologyReadPermitV1<'_>,
    ) -> Result<FlowSnapshotViewV1<'permit>, FlowTopologyError> {
        let slot = self.core.selected_slot(permit.transaction_epoch())?;
        Ok(FlowSnapshotViewV1 {
            snapshot: self.core.slots[slot].borrow(),
            generation: permit.transaction_epoch(),
            _permit: PhantomData,
        })
    }

    #[cfg(test)]
    pub(super) fn identity_for_test(&self) -> u64 {
        self.core.identity.load_acquire()
    }

    /// Consumes no caller-selected generation. The closed-and-drained flow
    /// transaction is the sole authority that can mint the next publication
    /// identity used by the packed snapshot core.
    pub(super) fn publish_under(
        &self,
        transition: &ClientFlowTransactionV1<'_>,
        snapshot: FlowAdmissionSnapshot,
    ) -> Result<(), FlowTopologyError> {
        transition
            .assert_current()
            .map_err(|_| FlowTopologyError::OwnershipLost)?;
        let generation = transition
            .publication_epoch()
            .map_err(|_| FlowTopologyError::OwnershipLost)?;
        self.core.publish_drained(generation, snapshot)
    }

    /// Copies the last coherent publication after the flow writer has closed
    /// admission and drained every reader of that generation. Directional
    /// lifecycle updates can patch this value without acquiring the opposite
    /// lifecycle owner.
    pub(super) fn copy_for_closed_writer(
        &self,
        transition: &ClientFlowTransactionV1<'_>,
    ) -> Result<FlowAdmissionSnapshot, FlowTopologyError> {
        transition
            .assert_current()
            .map_err(|_| FlowTopologyError::OwnershipLost)?;
        let previous = transition.previous_epoch();
        let slot = match self.core.selected_slot(previous) {
            Ok(slot) => slot,
            Err(FlowTopologyError::Busy) => {
                let publication = transition
                    .publication_epoch()
                    .map_err(|_| FlowTopologyError::OwnershipLost)?;
                self.core.selected_slot(publication)?
            }
            Err(error) => return Err(error),
        };
        Ok(duplicate_snapshot(self.core.slots[slot].borrow()))
    }
}

fn duplicate_snapshot(snapshot: &FlowAdmissionSnapshot) -> FlowAdmissionSnapshot {
    FlowAdmissionSnapshot {
        locked: snapshot.locked,
        client_flow: snapshot.client_flow,
        flow_claim_generation: snapshot.flow_claim_generation,
        flow_transition_generation: snapshot.flow_transition_generation,
        pending_icmp_client_lock: snapshot.pending_icmp_client_lock,
        pending_icmp_client_deadline: snapshot.pending_icmp_client_deadline,
        client_active_session_key: snapshot.client_active_session_key,
        upstream_active_session_key: snapshot.upstream_active_session_key,
        client_transmit_session_id: snapshot.client_transmit_session_id,
        client_receive_session_id: snapshot.client_receive_session_id,
        upstream_receive_session_id: snapshot.upstream_receive_session_id,
        upstream_transmit_session_id: snapshot.upstream_transmit_session_id,
        upstream_reply_id_acked: snapshot.upstream_reply_id_acked,
        upstream_handshake_deadline: snapshot.upstream_handshake_deadline,
        client_sessions: snapshot.client_sessions,
        upstream_sessions: snapshot.upstream_sessions,
        session_pool: snapshot.session_pool.clone(),
    }
}

impl Deref for FlowSnapshotViewV1<'_> {
    type Target = FlowAdmissionSnapshot;

    fn deref(&self) -> &Self::Target {
        self.snapshot
    }
}

impl FlowSnapshotViewV1<'_> {
    pub(crate) fn for_packet(
        &self,
        session_id: Option<super::SessionId>,
    ) -> super::PacketFlowSnapshot {
        self.snapshot.for_packet_at(self.generation, session_id)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AuthorityAtomic, FlowWrite, PackedSnapshotPublicationCoreV1, PhantomData,
        ProductionSnapshotSlotV1,
    };
    use crate::authority::AtomicProtocolId;
    use std::sync::atomic::AtomicU64;

    #[test]
    #[doc = "pkthere-miri|Packed flow-snapshot UnsafeCell publication|pkthere|--bin|pkthere|net::flow_state::snapshot_publication::tests::production_packed_snapshot_reuses_only_the_inactive_slot"]
    fn production_packed_snapshot_reuses_only_the_inactive_slot() {
        let core = PackedSnapshotPublicationCoreV1 {
            identity: AuthorityAtomic::<FlowWrite, AtomicU64>::new_u64(
                0,
                AtomicProtocolId::FlowGateSnapshot,
            ),
            slots: [
                ProductionSnapshotSlotV1::new(10_u64),
                ProductionSnapshotSlotV1::new(10_u64),
            ],
            _snapshot: PhantomData,
        };
        core.publish_drained(1, 20).expect("publish generation one");
        let first = core.selected_slot(1).expect("selected generation one");
        assert_eq!(*core.slots[first].borrow(), 20);
        core.publish_drained(2, 30).expect("publish generation two");
        let second = core.selected_slot(2).expect("selected generation two");
        assert_ne!(first, second);
        assert_eq!(*core.slots[second].borrow(), 30);
    }
}
