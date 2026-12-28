#![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

use super::{AssociationState, PublishedAssociation, PublishedAssociationMode};
use crate::atomic_core::{
    acknowledge_epoch_lane_for_writer, close_epoch_gate, epoch_lane_ready_for_close,
};
use crate::net::managed_socket::association_socket_ops::claimed_association_epoch;
use loom::sync::Arc;
use loom::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

fn wait_for(stage: &AtomicUsize, expected: usize) {
    while stage.load(Ordering::Acquire) < expected {
        loom::thread::yield_now();
    }
}

#[test]
#[doc = "pkthere-evidence|managed-socket-post-claim-epoch-binding|FLOW-LANE-ADMISSION-001|production-core|loom|net::managed_socket::association_epoch_loom::post_claim_publication_epoch_replaces_stale_optimistic_epoch_after_writer_handoff"]
fn post_claim_publication_epoch_replaces_stale_optimistic_epoch_after_writer_handoff() {
    loom::model(|| {
        let gate = Arc::new(AtomicU64::new(0));
        let lane = Arc::new(AtomicU64::new(0));
        let published = Arc::new(AtomicU64::new(
            PublishedAssociation::new(PublishedAssociationMode::Unconnected, 0)
                .expect("initial publication")
                .0,
        ));
        let association_epoch = Arc::new(AtomicU64::new(0));
        let stage = Arc::new(AtomicUsize::new(0));

        let observing_published = Arc::clone(&published);
        let observing_association = Arc::clone(&association_epoch);
        let observing_lane = Arc::clone(&lane);
        let observing_stage = Arc::clone(&stage);
        let observer = loom::thread::spawn(move || {
            let optimistic = PublishedAssociation(observing_published.load(Ordering::Acquire));
            assert_eq!(optimistic.epoch(), 0);
            observing_stage.store(1, Ordering::Release);
            wait_for(&observing_stage, 2);

            // This load models the publication read made only after the
            // association-state claim has serialized behind the first writer.
            let claimed = PublishedAssociation(observing_published.load(Ordering::Acquire));
            let state = AssociationState::Unconnected {
                epoch: observing_association.load(Ordering::Acquire),
            };
            let current = claimed_association_epoch(claimed, state)
                .expect("post-claim publication and state must agree");
            assert_eq!(current, 1);
            assert_eq!(
                epoch_lane_ready_for_close(observing_lane.load(Ordering::Acquire), current),
                Ok(true),
                "the successor writer must accept the current idle lane"
            );
        });

        let publishing_gate = Arc::clone(&gate);
        let publishing_lane = Arc::clone(&lane);
        let publishing_publication = Arc::clone(&published);
        let publishing_association = Arc::clone(&association_epoch);
        let publishing_stage = Arc::clone(&stage);
        let publisher = loom::thread::spawn(move || {
            wait_for(&publishing_stage, 1);
            let closing = close_epoch_gate(Arc::clone(&publishing_gate))
                .expect("first writer closes generation zero");
            assert!(
                acknowledge_epoch_lane_for_writer(&*publishing_lane, &closing)
                    .expect("first writer advances the idle lane")
            );
            let closed = closing.finish().expect("first writer finishes close");
            let next = closed.next_epoch();
            publishing_association.store(next, Ordering::Release);
            publishing_publication.store(
                PublishedAssociation::new(PublishedAssociationMode::Unconnected, next)
                    .expect("successor publication")
                    .0,
                Ordering::Release,
            );
            closed.reopen().expect("first writer reopens the gate");
            publishing_stage.store(2, Ordering::Release);
        });

        publisher.join().expect("first topology writer");
        observer.join().expect("successor topology writer");
    });
}

#[test]
#[should_panic(
    expected = "stale pre-claim epoch falsely classified a current idle lane as corrupt"
)]
#[doc = "pkthere-evidence|managed-socket-preclaim-epoch-weakened|FLOW-LANE-ADMISSION-001|negative-control|loom|net::managed_socket::association_epoch_loom::weakened_preclaim_epoch_falsely_rejects_current_idle_lane_after_writer_handoff"]
fn weakened_preclaim_epoch_falsely_rejects_current_idle_lane_after_writer_handoff() {
    loom::model(|| {
        let gate = Arc::new(AtomicU64::new(0));
        let lane = Arc::new(AtomicU64::new(0));
        let optimistic_epoch = 0;
        let closing = close_epoch_gate(Arc::clone(&gate)).expect("first writer closes gate");
        assert!(
            acknowledge_epoch_lane_for_writer(&*lane, &closing)
                .expect("first writer advances idle lane")
        );
        closing
            .finish()
            .expect("first writer finishes close")
            .reopen()
            .expect("first writer reopens gate");

        if epoch_lane_ready_for_close(lane.load(Ordering::Acquire), optimistic_epoch).is_err() {
            panic!("stale pre-claim epoch falsely classified a current idle lane as corrupt");
        }
    });
}
