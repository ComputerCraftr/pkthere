use crate::control_plane::wake::pending_control_wake_v1;
use crate::runtime_support::ShutdownControllerV1;
use crate::test_timing::CONTROL_WAKE_PUBLICATION_DELAY;
use crate::test_timing::RUNTIME_READINESS_WAIT;
use std::time::Instant;

#[test]
fn persistent_wake_interrupts_absolute_deadline_without_fallback_scan() {
    let (producer, consumer) = pending_control_wake_v1();
    let shutdown = ShutdownControllerV1::new(1).expect("shutdown");
    consumer
        .register_current_thread()
        .expect("register wake consumer");
    consumer.begin_drain().expect("initial clear");
    let notify = std::thread::spawn(move || {
        std::thread::sleep(CONTROL_WAKE_PUBLICATION_DELAY);
        producer.notify();
    });
    let started = Instant::now();
    consumer
        .wait_until(started + RUNTIME_READINESS_WAIT, &shutdown)
        .expect("wait for persistent token");
    notify.join().expect("wake producer");
    assert!(started.elapsed() < crate::test_timing::CONTROL_WAKE_DELIVERY_BOUND);
}

#[test]
fn publication_before_control_thread_registration_remains_pending() {
    let (producer, consumer) = pending_control_wake_v1();
    let shutdown = ShutdownControllerV1::new(1).expect("shutdown");
    producer.notify();
    consumer
        .register_current_thread()
        .expect("register after publication");
    let started = Instant::now();
    consumer
        .wait_until(started + RUNTIME_READINESS_WAIT, &shutdown)
        .expect("observe early persistent publication");
    assert!(started.elapsed() < crate::test_timing::BLOCKED_OPERATION_OBSERVATION_WAIT);
    assert!(consumer.publication_raced_with_drain());
    consumer.begin_drain().expect("consume pending publication");
    assert!(!consumer.publication_raced_with_drain());
}
