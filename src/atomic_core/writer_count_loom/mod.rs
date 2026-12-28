#![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

use super::{announce_writer, withdraw_writer};
use loom::sync::Arc;
use loom::sync::atomic::{AtomicU64, Ordering};
use loom::thread;

#[test]
#[doc = "pkthere-evidence|writer-count-announcement|ATOMIC-PUBLICATION-CATALOG-001|primitive-only|loom|atomic_core::writer_count_loom::primitive_writer_count_cannot_lose_a_concurrent_announcement"]
fn primitive_writer_count_cannot_lose_a_concurrent_announcement() {
    loom::model(|| {
        let count = Arc::new(AtomicU64::new(1));
        let announcing_count = Arc::clone(&count);
        let announcing = thread::spawn(move || announce_writer(&*announcing_count));
        let withdrawing_count = Arc::clone(&count);
        let withdrawing = thread::spawn(move || withdraw_writer(&*withdrawing_count));

        announcing
            .join()
            .expect("announcing actor")
            .expect("writer announcement");
        withdrawing
            .join()
            .expect("withdrawing actor")
            .expect("writer withdrawal");
        assert_eq!(count.load(Ordering::Acquire), 1);
    });
}
