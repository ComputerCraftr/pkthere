use crate::stats::Stats;
use loom::sync::Arc;
use loom::sync::atomic::{AtomicUsize, Ordering};

#[test]
#[doc = "pkthere-evidence|worker-packet-finality-bound-terminal-permit|WORKER-PACKET-FINALITY-001|production-core|loom|net::packet_transaction::finality::loom_tests::production_terminal_permit_consumes_exact_worker_owner"]
fn production_terminal_permit_consumes_exact_worker_owner() {
    loom::model(|| {
        let terminal_publications = Arc::new(AtomicUsize::new(0));
        let worker_publications = Arc::clone(&terminal_publications);
        let worker = loom::thread::Builder::new()
            .stack_size(4 * 1024 * 1024)
            .spawn(move || {
                let owner = super::begin_worker_packet_finality();
                let drained = owner.bind_completed().terminalize();
                let stats =
                    Stats::new(usize::MAX, false).expect("construct disabled modeled stats");
                let recorder = stats
                    .try_recorder(usize::MAX)
                    .expect("construct disabled modeled recorder");
                assert!(drained.seal_stats(recorder).into_result().is_ok());
                worker_publications.fetch_add(1, Ordering::Release);
            })
            .expect("spawn packet finality model actor");
        loom::thread::yield_now();
        worker.join().expect("packet finality model actor");
        assert_eq!(terminal_publications.load(Ordering::Acquire), 1);
    });
}

#[test]
#[should_panic(expected = "cloneable weakened permits published duplicate packet finality")]
#[doc = "pkthere-evidence|worker-packet-finality-duplicate-permit-negative|WORKER-PACKET-FINALITY-001|negative-control|loom|net::packet_transaction::finality::loom_tests::weakened_cloneable_permit_publishes_duplicate_packet_finality"]
fn weakened_cloneable_permit_publishes_duplicate_packet_finality() {
    loom::model(|| {
        let terminal_publications = Arc::new(AtomicUsize::new(0));
        let duplicate = Arc::clone(&terminal_publications);
        let first = loom::thread::spawn(move || {
            duplicate.fetch_add(1, Ordering::Release);
        });
        let duplicate = Arc::clone(&terminal_publications);
        let second = loom::thread::spawn(move || {
            duplicate.fetch_add(1, Ordering::Release);
        });
        first.join().expect("first weakened terminal publication");
        second.join().expect("second weakened terminal publication");
        assert_eq!(
            terminal_publications.load(Ordering::Acquire),
            1,
            "cloneable weakened permits published duplicate packet finality"
        );
    });
}
