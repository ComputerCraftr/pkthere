use super::StatsThreadWakeV1;
use crate::test_timing::STATS_WAKE_DELIVERY_WAIT;
use std::sync::Arc;
use std::time::Instant;

fn assert_wake_delivery(notify_before_registration: bool) {
    let wake = Arc::new(StatsThreadWakeV1::new());
    if notify_before_registration {
        wake.notify();
    }
    let (ready_sender, ready_receiver) = std::sync::mpsc::channel();
    let (elapsed_sender, elapsed_receiver) = std::sync::mpsc::channel();
    let waiter_wake = Arc::clone(&wake);
    let waiter = std::thread::spawn(move || {
        waiter_wake
            .register_current_thread()
            .expect("register stats waiter");
        ready_sender.send(()).expect("publish waiter readiness");
        let started = Instant::now();
        std::thread::park_timeout(STATS_WAKE_DELIVERY_WAIT);
        elapsed_sender
            .send(started.elapsed())
            .expect("publish wake latency");
    });
    ready_receiver
        .recv_timeout(STATS_WAKE_DELIVERY_WAIT)
        .expect("stats waiter readiness");
    if !notify_before_registration {
        wake.notify();
    }
    let elapsed = elapsed_receiver
        .recv_timeout(STATS_WAKE_DELIVERY_WAIT)
        .expect("stats wake delivery");
    waiter.join().expect("stats waiter");
    assert!(
        elapsed < crate::test_timing::STATS_WAKE_DELIVERY_WAIT,
        "stats wake depended on the deadline instead of the persistent token"
    );
}

#[test]
fn persistent_stats_wake_closes_registration_and_park_races() {
    assert_wake_delivery(true);
    assert_wake_delivery(false);
}
