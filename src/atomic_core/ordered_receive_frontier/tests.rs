use super::Ordering;
use super::{
    FREE, MAX_SEQUENCE, OrderedFrontierErrorV1, OrderedFrontierV1, OrderedLatencySampleV1,
    identity, ordered_latency_frontier_v1, retained_core, slot,
};
use crate::allocation_test_support::count_allocations;
#[cfg(loom)]
use crate::atomic_core::MonotonicClockV1;
use crate::atomic_core::ordered_receive_frontier::test_support::complete_modeled;
use crate::authority::AtomicProtocolId::StatsReceiveFrontier;
use crate::authority::protocol_rmw_count_for_test;
#[cfg(loom)]
use loom::thread as model_thread;
#[cfg(not(loom))]
use std::thread as model_thread;

#[cfg(not(loom))]
#[test]
#[doc = "pkthere-allocation-supplement|bound-frontier-completion-preallocated-anchor-v1"]
fn bound_completion_reuses_preallocated_anchor_without_allocation_or_refcount_change() {
    let (owner, mut producer, mut consumer) = ordered_latency_frontier_v1::<u64, 1>(0)
        .expect("frontier")
        .into_parts();
    let anchors = super::Arc::strong_count(&producer.core);
    let ((), allocations) = count_allocations(|| {
        let reservation = producer.reserve().expect("reserve");
        let received = producer
            .receive_succeeded(reservation, 11)
            .expect("receive");
        received
            .complete_fields(true, 17)
            .expect("bound completion");
        assert_eq!(
            consumer.pop_complete().expect("complete sample").latency_ns,
            17
        );
        let next = producer.reserve().expect("returned anchor supports reuse");
        next.cancel();
    });
    assert_eq!(allocations, 0);
    assert_eq!(super::Arc::strong_count(&producer.core), anchors);
    producer.terminal_release();
    consumer.terminal_release();
    owner.terminal_release();
}

#[cfg(not(loom))]
#[test]
#[doc = "pkthere-miri|Bound frontier completion and concurrent final endpoint retirement|pkthere|--bin|pkthere|atomic_core::ordered_receive_frontier::tests::bound_completion_survives_concurrent_last_endpoint_retirement"]
fn bound_completion_survives_concurrent_last_endpoint_retirement() {
    exercise_bound_completion_retirement();
}

#[cfg(loom)]
#[test]
#[doc = "pkthere-evidence|stats-bound-completion-last-endpoint-retirement|STATS-FINALITY-001|production-core|loom|atomic_core::ordered_receive_frontier::tests::bound_completion_and_last_endpoint_retirement_share_exact_core"]
fn bound_completion_and_last_endpoint_retirement_share_exact_core() {
    loom::model(exercise_bound_completion_retirement);
}

fn exercise_bound_completion_retirement() {
    let (owner, mut producer, mut consumer) = ordered_latency_frontier_v1::<u64, 1>(0)
        .expect("frontier")
        .into_parts();
    let reservation = producer.reserve().expect("reserve");
    let received = producer
        .receive_succeeded(reservation, 17)
        .expect("receive");
    owner.terminal_release();
    producer.terminal_release();
    let completion = model_thread::spawn(move || {
        received
            .complete_fields(true, 23)
            .expect("bound completion");
    });
    for _ in 0..3 {
        if let Ok(sample) = consumer.pop_complete() {
            assert_eq!(sample.latency_ns, 23);
            consumer.terminal_release();
            completion.join().expect("completion actor");
            return;
        }
        model_thread::yield_now();
    }
    completion.join().expect("completion actor");
    assert_eq!(
        consumer
            .pop_complete()
            .expect("completed sample")
            .latency_ns,
        23
    );
    consumer.terminal_release();
}

#[cfg(loom)]
#[test]
#[doc = "pkthere-evidence|stats-bound-anchor-return-before-publication|STATS-FINALITY-001|production-core|loom|atomic_core::ordered_receive_frontier::tests::bound_completion_returns_anchor_before_visible_reuse"]
fn bound_completion_returns_anchor_before_visible_reuse() {
    loom::model(|| {
        let (owner, mut producer, mut consumer) = ordered_latency_frontier_v1::<u64, 1>(0)
            .expect("frontier")
            .into_parts();
        let reservation = producer.reserve().expect("reserve");
        let received = producer
            .receive_succeeded(reservation, 17)
            .expect("receive");
        let completion = loom::thread::spawn(move || {
            received
                .complete_fields(true, 23)
                .expect("bound completion");
        });
        let mut consumed = false;
        for _ in 0..3 {
            if consumer.pop_complete().is_ok() {
                consumed = true;
                let next = producer
                    .reserve()
                    .expect("visible completion returned its anchor");
                next.cancel();
                break;
            }
            loom::thread::yield_now();
        }
        completion.join().expect("completion actor");
        if !consumed {
            assert_eq!(
                consumer
                    .pop_complete()
                    .expect("completed sample")
                    .latency_ns,
                23
            );
        }
        producer.terminal_release();
        consumer.terminal_release();
        owner.terminal_release();
    });
}

#[cfg(loom)]
#[test]
#[doc = "pkthere-evidence|stats-bound-anchor-reclamation-one-winner|STATS-FINALITY-001|production-core|loom|atomic_core::ordered_receive_frontier::tests::concurrent_endpoint_terminals_reclaim_each_anchor_once"]
fn concurrent_endpoint_terminals_reclaim_each_anchor_once() {
    loom::model(|| {
        let (owner, producer, consumer) = ordered_latency_frontier_v1::<u64, 1>(0)
            .expect("frontier")
            .into_parts();
        owner.terminal_release();
        let producer = loom::thread::spawn(move || producer.terminal_release());
        let consumer = loom::thread::spawn(move || consumer.terminal_release());
        producer.join().expect("producer terminal");
        consumer.join().expect("consumer terminal");
        // Loom's allocation ownership tracking also requires all self-anchors
        // to have been reclaimed, not merely a plausible terminal counter.
    });
}

#[cfg(loom)]
#[test]
#[should_panic(expected = "ordered frontier teardown lost returned anchor")]
#[doc = "pkthere-evidence|stats-bound-anchor-reclamation-gate-weakened|STATS-FINALITY-001|negative-control|loom|atomic_core::ordered_receive_frontier::tests::weakened_reclamation_gate_reclaims_the_same_anchor_twice"]
fn weakened_reclamation_gate_reclaims_the_same_anchor_twice() {
    loom::model(|| {
        let (owner, producer, consumer) = ordered_latency_frontier_v1::<u64, 1>(0)
            .expect("frontier")
            .into_parts();
        let retained = super::Arc::clone(&producer.core);
        owner.terminal_release();
        producer.terminal_release();
        consumer.terminal_release();
        // Weaken exactly the actual once-only reclamation latch after the
        // first terminal consumed every mailbox owner.
        retained
            .terminal_roles_remaining
            .store(1, Ordering::Release);
        super::reclaim_idle_anchors(&retained);
    });
}

#[cfg(loom)]
#[test]
#[should_panic(expected = "terminal publication must return the exact anchor before reuse")]
#[doc = "pkthere-evidence|stats-bound-anchor-return-after-publication-weakened|STATS-FINALITY-001|negative-control|loom|atomic_core::ordered_receive_frontier::tests::weakened_terminal_before_anchor_return_exposes_unreusable_generation"]
fn weakened_terminal_before_anchor_return_exposes_unreusable_generation() {
    loom::model(|| {
        let (_owner, mut producer, mut consumer) = ordered_latency_frontier_v1::<u64, 1>(0)
            .expect("frontier")
            .into_parts();
        let reservation = producer.reserve().expect("reserve");
        let mut received = producer
            .receive_succeeded(reservation, 17)
            .expect("receive");
        let anchor = received.anchor.take().expect("packet-bound anchor");
        let slot = slot(retained_core(&anchor), received.sequence).expect("slot");
        super::write_completion(slot, true, 23);
        // Weaken the actual terminal ordering, not a replacement model: expose
        // COMPLETE while the token still holds the not-yet-returned anchor.
        super::transition(slot, received.sequence, super::RECEIVED, super::COMPLETE)
            .expect("weakened publication");
        assert_eq!(
            consumer
                .pop_complete()
                .expect("visible completion")
                .latency_ns,
            23
        );
        assert!(
            producer.reserve().is_ok(),
            "terminal publication must return the exact anchor before reuse"
        );
    });
}

#[cfg(loom)]
#[test]
#[should_panic(expected = "weakened occupied frontier discarded its retained observation")]
#[doc = "pkthere-evidence|stats-stalled-consumer-slot-overwrite-weakened|STATS-FRONTIER-CERTIFICATION-001|negative-control|loom|atomic_core::ordered_receive_frontier::tests::weakened_occupied_generation_reuse_loses_the_stalled_consumers_sample"]
fn weakened_occupied_generation_reuse_loses_the_stalled_consumers_sample() {
    loom::model(|| {
        let (owner, mut producer, mut consumer) = ordered_latency_frontier_v1::<u64, 1>(0)
            .expect("frontier")
            .into_parts();
        let reservation = producer.reserve().expect("first reservation");
        let received = producer
            .receive_succeeded(reservation, 10)
            .expect("first receive");
        complete_modeled(&mut producer, received, true, 11).expect("first completion");
        // Weaken only the production ring's no-overwrite predicate. No fake
        // queue/model replaces its actual identity, cells or consumer core.
        let occupied =
            slot(retained_core(&producer.core), producer.next_sequence).expect("occupied slot");
        occupied
            .identity
            .store(identity(producer.next_sequence, FREE), Ordering::Release);
        let reservation = producer.reserve().expect("incorrect successor reservation");
        let received = producer
            .receive_succeeded(reservation, 20)
            .expect("successor receive");
        complete_modeled(&mut producer, received, true, 21).expect("successor completion");
        let preserved = consumer
            .pop_complete()
            .is_ok_and(|sample| sample.received_at == 10);
        producer.terminal_release();
        consumer.terminal_release();
        owner.terminal_release();
        assert!(
            preserved,
            "weakened occupied frontier discarded its retained observation"
        );
    });
}

#[cfg(loom)]
pub(crate) fn frontier_without_certification_for_negative_control<
    Timestamp: Copy,
    const N: usize,
>(
    consumer: &mut super::OrderedLatencyConsumerV1<Timestamp, N>,
) -> Result<super::OrderedFrontierV1<Timestamp>, super::OrderedFrontierErrorV1> {
    let sequence = consumer.next_sequence;
    let core = super::retained_core(&consumer.core);
    let slot = super::slot(core, sequence)?;
    super::frontier_from_observed(
        slot,
        core.producer,
        sequence,
        slot.identity.load(Ordering::Acquire),
    )
}

#[cfg(loom)]
pub(crate) fn frontier_with_post_rmw_certificate_for_negative_control<
    Timestamp: Copy,
    const N: usize,
    Clock,
>(
    consumer: &mut super::OrderedLatencyConsumerV1<Timestamp, N>,
    clock: &Clock,
) -> Result<super::CertifiedFrontierObservationV1<Timestamp>, super::OrderedFrontierErrorV1>
where
    Clock: MonotonicClockV1<Instant = Timestamp>,
{
    let frontier = consumer.frontier()?;
    let certified_before = clock.sample();
    let idle_certificate = matches!(frontier, super::OrderedFrontierV1::Idle).then_some(
        super::IdleFrontierCertificateV1 {
            certified_before,
            producer: consumer.core.producer,
            local_sequence: consumer.next_sequence,
        },
    );
    Ok(super::CertifiedFrontierObservationV1 {
        frontier,
        idle_certificate,
    })
}

#[test]
#[doc = "pkthere-miri|Ordered receive frontier initializes reads completes reuses and releases every exact slot and Arc anchor once|pkthere|--bin|pkthere|atomic_core::ordered_receive_frontier::tests::reservation_receive_completion_and_reuse_are_generation_bound"]
fn reservation_receive_completion_and_reuse_are_generation_bound() {
    let (owner, mut producer, mut consumer) = ordered_latency_frontier_v1::<u64, 1>(3)
        .expect("frontier")
        .into_parts();
    let reservation = producer.reserve().expect("reserve first");
    assert_eq!(consumer.frontier(), Ok(OrderedFrontierV1::Reserved));
    let received = producer
        .receive_succeeded(reservation, 7)
        .expect("publish receive");
    assert_eq!(
        consumer.frontier(),
        Ok(OrderedFrontierV1::Received {
            received_at: 7,
            producer: 3,
            local_sequence: 0,
        })
    );
    complete_modeled(&mut producer, received, true, 11).expect("complete sample");
    assert_eq!(
        consumer.pop_complete(),
        Ok(OrderedLatencySampleV1 {
            received_at: 7,
            producer: 3,
            local_sequence: 0,
            c2u: true,
            latency_ns: 11,
        })
    );
    let second = producer.reserve().expect("reuse physical slot");
    second.cancel();
    assert_eq!(consumer.frontier(), Ok(OrderedFrontierV1::Idle));
    producer.terminal_release();
    consumer.terminal_release();
    owner.terminal_release();
}

#[test]
fn protocol_rmw_accounting_certifies_each_idle_observation() {
    let before = protocol_rmw_count_for_test(StatsReceiveFrontier);
    let (owner, mut producer, mut consumer) = ordered_latency_frontier_v1::<u64, 1>(0)
        .expect("frontier")
        .into_parts();
    let reservation = producer.reserve().expect("reserve");
    assert_eq!(
        crate::authority::protocol_rmw_count_for_test(
            crate::authority::AtomicProtocolId::StatsReceiveFrontier,
        ) - before,
        1,
        "the successful reservation CAS is counted"
    );
    let received = producer.receive_succeeded(reservation, 1).expect("receive");
    complete_modeled(&mut producer, received, true, 2).expect("complete");
    assert_eq!(
        crate::authority::protocol_rmw_count_for_test(
            crate::authority::AtomicProtocolId::StatsReceiveFrontier,
        ) - before,
        3,
        "reservation, receive, and completion ownership transitions are counted"
    );
    assert!(matches!(
        consumer.frontier().expect("observe complete frontier"),
        OrderedFrontierV1::Complete(_)
    ));
    let observed_complete = protocol_rmw_count_for_test(StatsReceiveFrontier);
    assert_eq!(
        observed_complete - before,
        3,
        "complete needs no idle certificate"
    );
    let sample = consumer.pop_complete().expect("consume sample");
    assert_eq!(sample.received_at, 1);
    assert_eq!(sample.producer, 0);
    assert!(sample.c2u);
    assert_eq!(sample.latency_ns, 2);
    assert!(matches!(
        consumer.frontier().expect("certify idle frontier"),
        OrderedFrontierV1::Idle
    ));
    let first_idle = protocol_rmw_count_for_test(StatsReceiveFrontier);
    assert_eq!(first_idle - observed_complete, 1);
    assert!(matches!(
        consumer.frontier().expect("recertify idle frontier"),
        OrderedFrontierV1::Idle
    ));
    assert_eq!(
        crate::authority::protocol_rmw_count_for_test(
            crate::authority::AtomicProtocolId::StatsReceiveFrontier,
        ),
        first_idle + 1,
        "a sticky idle bit cannot substitute for a later certification point"
    );
    producer.terminal_release();
    consumer.terminal_release();
    owner.terminal_release();
}

#[test]
fn explicit_received_packet_exclusion_does_not_block_successor() {
    let (owner, mut producer, mut consumer) = ordered_latency_frontier_v1::<u64, 2>(0)
        .expect("frontier")
        .into_parts();
    let reservation = producer.reserve().expect("reserve");
    let first = producer
        .receive_succeeded(reservation, 1)
        .expect("received");
    first.exclude();
    let reservation = producer.reserve().expect("reserve successor");
    let second = producer
        .receive_succeeded(reservation, 2)
        .expect("received successor");
    complete_modeled(&mut producer, second, false, 9).expect("complete successor");
    assert_eq!(
        consumer.frontier(),
        Ok(OrderedFrontierV1::Complete(OrderedLatencySampleV1 {
            received_at: 2,
            producer: 0,
            local_sequence: 1,
            c2u: false,
            latency_ns: 9,
        }))
    );
    producer.terminal_release();
    consumer.terminal_release();
    owner.terminal_release();
}

#[test]
fn physical_frontier_endpoint_drop_is_allocation_free_and_owner_retains_storage() {
    let (owner, producer, consumer) = ordered_latency_frontier_v1::<u64, 1>(0)
        .expect("frontier")
        .into_parts();
    producer.terminal_release();
    consumer.terminal_release();
    owner.terminal_release();
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-atomic-core-ordered-receive-frontier-orderedlatencycoreowner-drop|drop"]
#[doc = "pkthere-allocation-evidence|allocation-drop-atomic-core-ordered-receive-frontier-orderedlatencyproducer-drop|drop"]
#[doc = "pkthere-allocation-evidence|allocation-drop-atomic-core-ordered-receive-frontier-orderedlatencyconsumer-drop|drop"]
fn armed_frontier_drop_is_allocation_free_fixed_evidence_and_retains_anchors() {
    super::reset_frontier_abandonments_for_test();
    let (owner, producer, consumer): (
        super::OrderedLatencyCoreOwnerV1<u64, 1>,
        super::OrderedLatencyProducerV1<u64, 1>,
        super::OrderedLatencyConsumerV1<u64, 1>,
    ) = ordered_latency_frontier_v1::<u64, 1>(0)
        .expect("frontier")
        .into_parts();
    let ((), allocations) = count_allocations(|| {
        drop(producer);
        drop(consumer);
        drop(owner);
    });
    assert_eq!(allocations, 0);
    assert_eq!(super::frontier_abandonments_for_test(), [1, 1, 0, 0, 1]);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-atomic-core-ordered-receive-frontier-receivefrontierreservation-drop|drop"]
#[doc = "pkthere-allocation-evidence|allocation-drop-atomic-core-ordered-receive-frontier-receivedfrontierpacket-drop|drop"]
fn armed_frontier_token_drop_is_allocation_free_and_records_exact_fixed_evidence() {
    super::reset_frontier_abandonments_for_test();
    let (reservation_owner, mut reservation_producer, reservation_consumer) =
        ordered_latency_frontier_v1::<u64, 1>(0)
            .expect("reservation frontier")
            .into_parts();
    let reservation: super::ReceiveFrontierReservationV1<u64, 1> =
        reservation_producer.reserve().expect("reservation");

    let (received_owner, mut received_producer, received_consumer) =
        ordered_latency_frontier_v1::<u64, 1>(1)
            .expect("received frontier")
            .into_parts();
    let received_reservation = received_producer.reserve().expect("received reservation");
    let received: super::ReceivedFrontierPacketV1<u64, 1> = received_producer
        .receive_succeeded(received_reservation, 7)
        .expect("received packet");

    let ((), allocations) = count_allocations(|| {
        drop(reservation);
        drop(received);
    });

    assert_eq!(allocations, 0);
    assert_eq!(super::frontier_abandonments_for_test(), [0, 0, 1, 1, 0]);
    drop(reservation_producer);
    drop(reservation_consumer);
    drop(reservation_owner);
    drop(received_producer);
    drop(received_consumer);
    drop(received_owner);
}

#[test]
#[doc = "pkthere-evidence|stats-receive-abandonment-negative|STATS-FINALITY-001|negative-control|native|atomic_core::ordered_receive_frontier::tests::armed_received_packet_abandonment_keeps_the_exact_fatal_backstop"]
fn armed_received_packet_abandonment_keeps_the_exact_fatal_backstop() {
    super::reset_frontier_abandonments_for_test();
    let (owner, mut producer, consumer) = ordered_latency_frontier_v1::<u64, 1>(0)
        .expect("frontier")
        .into_parts();
    let reservation = producer.reserve().expect("reserve");
    let received = producer
        .receive_succeeded(reservation, 1)
        .expect("publish receive");

    drop(received);
    assert_eq!(super::frontier_abandonments_for_test(), [0, 0, 0, 1, 0]);
    // The armed packet deliberately retains its anchor and live obligation;
    // endpoint/core Drops below are therefore also abandonment evidence.
    drop(producer);
    drop(consumer);
    drop(owner);
}

#[test]
fn reservation_capacity_and_cursor_exhaustion_are_explicit() {
    let (owner, mut producer, mut consumer) = ordered_latency_frontier_v1::<u64, 1>(0)
        .expect("frontier")
        .into_parts();
    let reservation = producer.reserve().expect("reserve only slot");
    assert!(matches!(
        producer.reserve(),
        Err(OrderedFrontierErrorV1::Full)
    ));
    reservation.cancel();
    assert_eq!(consumer.frontier(), Ok(OrderedFrontierV1::Idle));

    producer.next_sequence = MAX_SEQUENCE;
    consumer.next_sequence = MAX_SEQUENCE;
    let slot = slot(retained_core(&producer.core), MAX_SEQUENCE).expect("exhaustion slot");
    slot.identity
        .store(identity(MAX_SEQUENCE, FREE), Ordering::Release);
    let terminal = producer.reserve().expect("reserve final sequence");
    terminal.cancel();
    assert_eq!(
        consumer.frontier(),
        Err(OrderedFrontierErrorV1::SequenceExhausted)
    );
    assert!(matches!(
        producer.reserve(),
        Err(OrderedFrontierErrorV1::SequenceExhausted)
    ));
    producer.terminal_release();
    consumer.terminal_release();
    owner.terminal_release();
}

#[test]
fn final_complete_sample_is_delivered_before_exhaustion_becomes_terminal() {
    let (owner, mut producer, mut consumer) = ordered_latency_frontier_v1::<u64, 1>(4)
        .expect("frontier")
        .into_parts();
    producer.next_sequence = MAX_SEQUENCE;
    consumer.next_sequence = MAX_SEQUENCE;
    let slot = slot(retained_core(&producer.core), MAX_SEQUENCE).expect("terminal slot");
    slot.identity
        .store(identity(MAX_SEQUENCE, FREE), Ordering::Release);
    let reservation = producer.reserve().expect("terminal reservation");
    let received = producer
        .receive_succeeded(reservation, 17)
        .expect("terminal receive");
    complete_modeled(&mut producer, received, false, 23).expect("terminal completion");
    assert_eq!(
        consumer.pop_complete(),
        Ok(OrderedLatencySampleV1 {
            received_at: 17,
            producer: 4,
            local_sequence: MAX_SEQUENCE,
            c2u: false,
            latency_ns: 23,
        })
    );
    assert_eq!(
        consumer.frontier(),
        Err(OrderedFrontierErrorV1::SequenceExhausted)
    );
    producer.terminal_release();
    consumer.terminal_release();
    owner.terminal_release();
}

#[test]
#[doc = "pkthere-miri|Ordered frontier pointer-free anchor teardown|pkthere|--bin|pkthere|atomic_core::ordered_receive_frontier::tests::control_owner_can_retire_before_pointer_free_token_terminalization"]
fn control_owner_can_retire_before_pointer_free_token_terminalization() {
    let (owner, mut producer, mut consumer) = ordered_latency_frontier_v1::<u64, 1>(0)
        .expect("frontier")
        .into_parts();
    let reservation = producer.reserve().expect("reserve");
    let received = producer.receive_succeeded(reservation, 1).expect("receive");
    owner.terminal_release();
    assert!(matches!(
        consumer.frontier(),
        Ok(OrderedFrontierV1::Received { received_at: 1, .. })
    ));
    received.exclude();
    assert_eq!(consumer.frontier(), Ok(OrderedFrontierV1::Idle));
    producer.terminal_release();
    consumer.terminal_release();
}

#[test]
fn owner_retirement_with_a_live_reservation_keeps_producer_terminalization_safe() {
    let (owner, mut producer, consumer) = ordered_latency_frontier_v1::<u64, 1>(0)
        .expect("frontier")
        .into_parts();
    let reservation = producer.reserve().expect("reserve");
    owner.terminal_release();
    reservation.cancel();
    producer.terminal_release();
    consumer.terminal_release();
}

#[test]
fn owner_retirement_with_a_live_received_packet_keeps_completion_safe() {
    let (owner, mut producer, consumer) = ordered_latency_frontier_v1::<u64, 1>(0)
        .expect("frontier")
        .into_parts();
    let reservation = producer.reserve().expect("reserve");
    let received = producer.receive_succeeded(reservation, 9).expect("receive");
    owner.terminal_release();
    complete_modeled(&mut producer, received, true, 3).expect("terminal completion");
    producer.terminal_release();
    consumer.terminal_release();
}
