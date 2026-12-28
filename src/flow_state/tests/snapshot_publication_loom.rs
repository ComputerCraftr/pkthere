use crate::atomic_core::loom_backend::LoomAtomicU64;
use crate::atomic_core::{acknowledge_epoch_lane_for_writer, acquire_epoch_lane, close_epoch_gate};
use crate::authority::ReviewedSynchronizationOwnerV1;
use crate::authority::{load_modeled_copy_cell, store_modeled_copy_cell};
use crate::flow_state::snapshot_publication::loom_test_support::publish_identity_before_slot;
use crate::flow_state::tests::snapshot_publication::{
    PackedSnapshotPublicationCoreV1, SnapshotSlotV1,
};
use loom::cell::UnsafeCell;
use loom::sync::Arc;
use loom::sync::atomic::AtomicU64;

// SAFETY: this is the Loom storage backend for the same generation-bound,
// closed-and-drained snapshot slot ownership protocol used in production.
struct LoomSlot(UnsafeCell<u64>);

impl ReviewedSynchronizationOwnerV1 for LoomSlot {}

impl SnapshotSlotV1<u64> for LoomSlot {
    fn replace(&self, value: u64) {
        store_modeled_copy_cell(&self.0, value);
    }
}

impl LoomSlot {
    fn load(&self) -> u64 {
        load_modeled_copy_cell(&self.0)
    }
}

#[test]
#[doc = "pkthere-evidence|flow-snapshot|ATOMIC-PUB-001|production-core|loom|net::flow_state::tests::snapshot_publication_loom::packed_identity_publishes_generation_and_slot_together"]
fn packed_identity_publishes_generation_and_slot_together() {
    loom::model(|| {
        let core = Arc::new(PackedSnapshotPublicationCoreV1 {
            identity: LoomAtomicU64::new(0),
            slots: [LoomSlot(UnsafeCell::new(10)), LoomSlot(UnsafeCell::new(10))],
            _snapshot: std::marker::PhantomData,
        });
        let writer = Arc::clone(&core);
        let publish = loom::thread::spawn(move || writer.publish_drained(1, 20));
        let reader = Arc::clone(&core);
        let observe = loom::thread::spawn(move || {
            if let Ok(slot) = reader.selected_slot(1) {
                assert_eq!(reader.slots[slot].load(), 20);
            }
        });
        assert_eq!(publish.join().expect("snapshot publisher"), Ok(()));
        observe.join().expect("snapshot observer");
    });
}

#[test]
#[doc = "pkthere-evidence|flow-snapshot-stale-generation|ATOMIC-PUB-001|production-core|loom|net::flow_state::tests::snapshot_publication_loom::stale_generation_cannot_read_reused_slot"]
fn stale_generation_cannot_read_reused_slot() {
    loom::model(|| {
        let core = Arc::new(PackedSnapshotPublicationCoreV1 {
            identity: LoomAtomicU64::new(0),
            slots: [LoomSlot(UnsafeCell::new(1)), LoomSlot(UnsafeCell::new(1))],
            _snapshot: std::marker::PhantomData,
        });
        let publisher = Arc::clone(&core);
        loom::thread::spawn(move || {
            publisher
                .publish_drained(1, 2)
                .expect("publish generation one");
            publisher
                .publish_drained(2, 3)
                .expect("publish generation two");
        })
        .join()
        .expect("snapshot publisher");
        assert!(core.selected_slot(1).is_err());
        let current = core.selected_slot(2).expect("current generation");
        assert_eq!(core.slots[current].load(), 3);
    });
}

#[test]
#[doc = "pkthere-evidence|flow-snapshot-gate-drain|ATOMIC-PUB-001|production-core|loom|net::flow_state::tests::snapshot_publication_loom::production_gate_drain_prevents_snapshot_slot_reuse_under_a_reader"]
fn production_gate_drain_prevents_snapshot_slot_reuse_under_a_reader() {
    loom::model(|| {
        let gate = Arc::new(AtomicU64::new(0));
        let lane = Arc::new(AtomicU64::new(0));
        let core = Arc::new(PackedSnapshotPublicationCoreV1 {
            identity: LoomAtomicU64::new(0),
            slots: [LoomSlot(UnsafeCell::new(10)), LoomSlot(UnsafeCell::new(10))],
            _snapshot: std::marker::PhantomData,
        });
        let (admitted_tx, admitted_rx) = loom::sync::mpsc::channel();
        let (closed_tx, closed_rx) = loom::sync::mpsc::channel();

        let reader_gate = Arc::clone(&gate);
        let reader_lane = Arc::clone(&lane);
        let reader_core = Arc::clone(&core);
        let reader = loom::thread::spawn(move || {
            let permit = acquire_epoch_lane(reader_gate, reader_lane).expect("reader admission");
            let selected = reader_core
                .selected_slot(permit.epoch())
                .expect("matching snapshot identity");
            admitted_tx.send(()).expect("announce admitted reader");
            closed_rx.recv().expect("writer closed admission");
            assert_eq!(reader_core.slots[selected].load(), 10);
            permit.release().expect("release snapshot reader");
        });

        let writer_gate = Arc::clone(&gate);
        let writer_lane = Arc::clone(&lane);
        let writer_core = Arc::clone(&core);
        let writer = loom::thread::spawn(move || {
            admitted_rx.recv().expect("reader admitted");
            let first = close_epoch_gate(Arc::clone(&writer_gate)).expect("close first generation");
            let first_epoch = first.next_epoch();
            closed_tx.send(()).expect("announce closed admission");
            while !acknowledge_epoch_lane_for_writer(&*writer_lane, &first)
                .expect("first lane acknowledgement")
            {
                loom::thread::yield_now();
            }
            let first = first.finish().expect("close first generation");
            writer_core
                .publish_drained(first_epoch, 20)
                .expect("publish first generation");
            first.reopen().expect("reopen first generation");

            let second =
                close_epoch_gate(Arc::clone(&writer_gate)).expect("close second generation");
            let second_epoch = second.next_epoch();
            assert!(
                acknowledge_epoch_lane_for_writer(&*writer_lane, &second)
                    .expect("second lane acknowledgement")
            );
            let second = second.finish().expect("close second generation");
            writer_core
                .publish_drained(second_epoch, 30)
                .expect("reuse drained inactive slot");
            second.reopen().expect("reopen second generation");
        });

        reader.join().expect("reader actor");
        writer.join().expect("writer actor");
        let selected = core.selected_slot(2).expect("final snapshot generation");
        assert_eq!(core.slots[selected].load(), 30);
    });
}

#[test]
#[should_panic(expected = "weakened split snapshot publication exposed stale slot contents")]
#[doc = "pkthere-evidence|flow-snapshot-split-publication-weakened|ATOMIC-PUB-001|negative-control|loom|net::flow_state::tests::snapshot_publication_loom::weakened_snapshot_identity_before_slot_exposes_stale_contents"]
fn weakened_snapshot_identity_before_slot_exposes_stale_contents() {
    loom::model(|| {
        let core = Arc::new(PackedSnapshotPublicationCoreV1 {
            identity: LoomAtomicU64::new(0),
            slots: [LoomSlot(UnsafeCell::new(10)), LoomSlot(UnsafeCell::new(10))],
            _snapshot: std::marker::PhantomData,
        });
        let writer = Arc::clone(&core);
        let publish = loom::thread::spawn(move || publish_identity_before_slot(&writer, 1, 20));
        let reader = Arc::clone(&core);
        let observe = loom::thread::spawn(move || {
            if let Ok(slot) = reader.selected_slot(1) {
                assert_eq!(
                    reader.slots[slot].load(),
                    20,
                    "weakened split snapshot publication exposed stale slot contents"
                );
            }
        });
        publish.join().unwrap().unwrap();
        observe.join().unwrap();
    });
}
