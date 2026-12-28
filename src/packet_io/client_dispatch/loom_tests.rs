use super::{C2uDispatchTerminalV1, ConsumedC2uDispatchTerminalV1};
use crate::diagnostics::PacketTraceId;
use crate::net::session::CompletedPacketWithoutSendV1;
use crate::net::session::test_support::completed_without_send;
use loom::sync::Arc;
use loom::sync::atomic::{AtomicUsize, Ordering};
use loom::thread;

#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
#[must_use = "the modeled packet owner must reach one terminal Drop"]
struct ModeledPacketOwnerV1 {
    drops: Arc<AtomicUsize>,
}

impl Drop for ModeledPacketOwnerV1 {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::Release);
    }
}

fn completed(owner: ModeledPacketOwnerV1) -> CompletedPacketWithoutSendV1<ModeledPacketOwnerV1> {
    completed_without_send(owner)
}

fn trace() -> PacketTraceId {
    PacketTraceId {
        worker_id: 0,
        c2u: true,
        packet_id: 1,
    }
}

#[test]
#[doc = "pkthere-evidence|c2u-dispatch-exact-terminal-owner|LIFECYCLE-API-SURFACE-001|production-core|loom|net::packet_transaction::dispatch::packet_finality::finality::loom_tests::production_c2u_terminal_consumes_the_exact_stats_completed_owner_once"]
fn production_c2u_terminal_consumes_the_exact_stats_completed_owner_once() {
    loom::model(|| {
        let drops = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&drops);
        let terminal = C2uDispatchTerminalV1::from_no_send(
            completed(ModeledPacketOwnerV1 {
                drops: Arc::clone(&drops),
            }),
            trace(),
        );
        thread::spawn(move || {
            let ConsumedC2uDispatchTerminalV1::Complete { owner } = terminal.consume() else {
                panic!("backend completion selected a foreign C2U terminal state");
            };
            drop(owner);
        })
        .join()
        .unwrap_or_else(|_| panic!("modeled terminal thread failed"));
        assert_eq!(observed.load(Ordering::Acquire), 1);
    });
}

#[test]
#[should_panic(expected = "abandoned actual terminal cannot count as completed packet finality")]
#[doc = "pkthere-evidence|c2u-dispatch-abandoned-terminal-negative|LIFECYCLE-API-SURFACE-001|negative-control|loom|net::packet_transaction::dispatch::packet_finality::finality::loom_tests::abandoning_actual_terminal_cannot_be_reported_as_completed"]
fn abandoning_actual_terminal_cannot_be_reported_as_completed() {
    loom::model(|| {
        let drops = Arc::new(AtomicUsize::new(0));
        let terminal = C2uDispatchTerminalV1::from_no_send(
            completed(ModeledPacketOwnerV1 {
                drops: Arc::clone(&drops),
            }),
            trace(),
        );
        // Omit the actual consuming terminal, rather than manufacturing a
        // second unrelated test owner. Fixed abandonment must not run normal
        // packet cleanup or be credited as its successful completion.
        thread::spawn(move || drop(terminal))
            .join()
            .unwrap_or_else(|_| panic!("modeled abandonment thread failed"));
        assert_eq!(
            drops.load(Ordering::Acquire),
            1,
            "abandoned actual terminal cannot count as completed packet finality",
        );
    });
}
