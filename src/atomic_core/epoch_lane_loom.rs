use super::{
    EpochGatePhase, acknowledge_epoch_lane_for_writer, acquire_epoch_lane, close_epoch_gate,
    decode_epoch_gate, epoch_lane_ready_for_close,
};
use loom::sync::Arc;
use loom::sync::atomic::{AtomicU64, Ordering};

#[test]
#[doc = "pkthere-evidence|epoch-lane-cancelled-close|SEQCST-DEPENDENCY-001|primitive-only|loom|atomic_core::epoch_lane_loom::production_epoch_lane_cancelled_close_invalidates_old_reader_without_waiting"]
fn production_epoch_lane_cancelled_close_invalidates_old_reader_without_waiting() {
    loom::model(|| {
        let gate = Arc::new(AtomicU64::new(0));
        let lane = Arc::new(AtomicU64::new(0));
        let old_reader = acquire_epoch_lane(Arc::clone(&gate), Arc::clone(&lane))
            .expect("acquire old-generation reader");
        let transition = close_epoch_gate(Arc::clone(&gate)).expect("begin nonblocking close");
        let next_epoch = transition.next_epoch();
        assert_eq!(
            acknowledge_epoch_lane_for_writer(&*lane, &transition),
            Ok(false),
            "active reader prevents immediate writer ownership"
        );
        transition
            .cancel()
            .expect("cancel close at fresh generation");
        assert_eq!(
            epoch_lane_ready_for_close(lane.load(Ordering::Acquire), next_epoch),
            Ok(false),
            "a second writer must not advance past an outstanding prior-generation reader"
        );
        let new_reader = acquire_epoch_lane(Arc::clone(&gate), Arc::new(AtomicU64::new(1)))
            .expect("fresh generation admits independently");
        old_reader.release().expect("release old reader");
        assert_eq!(lane.load(Ordering::Acquire), next_epoch);
        assert_eq!(
            epoch_lane_ready_for_close(lane.load(Ordering::Acquire), next_epoch),
            Ok(true),
            "the consuming reader release enables the next close"
        );
        new_reader.release().expect("release new reader");
        assert_eq!(
            decode_epoch_gate(gate.load(Ordering::Acquire)),
            Ok((EpochGatePhase::Open, next_epoch))
        );
    });
}

#[test]
#[doc = "pkthere-evidence|epoch-gate-bound-cancel|FLOW-LANE-ADMISSION-001|production-core|loom|atomic_core::epoch_lane_loom::production_bound_gate_close_and_cancel_serialize_without_foreign_terminalization"]
fn production_bound_gate_close_and_cancel_serialize_without_foreign_terminalization() {
    loom::model(|| {
        let gate = Arc::new(AtomicU64::new(0));
        let first_gate = Arc::clone(&gate);
        let first = loom::thread::spawn(move || {
            if let Ok(closing) = close_epoch_gate(Arc::clone(&first_gate)) {
                closing.cancel().expect("cancel exact bound gate");
            }
        });
        let second_gate = Arc::clone(&gate);
        let second = loom::thread::spawn(move || {
            if let Ok(closing) = close_epoch_gate(Arc::clone(&second_gate)) {
                closing.cancel().expect("cancel second exact bound gate");
            }
        });
        first.join().expect("first closer");
        second.join().expect("second closer");
        assert!(matches!(
            decode_epoch_gate(gate.load(Ordering::Acquire)),
            Ok((EpochGatePhase::Open, 1 | 2))
        ));
    });
}

#[test]
#[doc = "pkthere-evidence|epoch-gate-bound-reopen|FLOW-LANE-ADMISSION-001|production-core|loom|atomic_core::epoch_lane_loom::production_bound_closed_permit_reopens_only_its_owned_gate_after_drain"]
fn production_bound_closed_permit_reopens_only_its_owned_gate_after_drain() {
    loom::model(|| {
        let gate = Arc::new(AtomicU64::new(0));
        let lane = Arc::new(AtomicU64::new(0));
        let reader =
            acquire_epoch_lane(Arc::clone(&gate), Arc::clone(&lane)).expect("admit exact reader");
        let writer_gate = Arc::clone(&gate);
        let writer_lane = Arc::clone(&lane);
        let writer = loom::thread::spawn(move || {
            let closing = close_epoch_gate(Arc::clone(&writer_gate)).expect("close exact gate");
            while !acknowledge_epoch_lane_for_writer(&*writer_lane, &closing)
                .expect("observe exact lane")
            {
                loom::thread::yield_now();
            }
            let closed = closing.finish().expect("finish exact close");
            closed.reopen().expect("reopen exact bound gate");
        });
        loom::thread::yield_now();
        reader.release().expect("release exact reader");
        writer.join().expect("bound writer");
        assert!(matches!(
            decode_epoch_gate(gate.load(Ordering::Acquire)),
            Ok((EpochGatePhase::Open, 1))
        ));
    });
}

#[test]
#[should_panic(expected = "forgeable epoch scalar closed a foreign gate")]
#[doc = "pkthere-evidence|epoch-gate-forgeable-token|FLOW-LANE-ADMISSION-001|negative-control|loom|atomic_core::epoch_lane_loom::weakened_forgeable_epoch_scalar_can_terminalize_a_foreign_gate"]
fn weakened_forgeable_epoch_scalar_can_terminalize_a_foreign_gate() {
    loom::model(|| {
        let exact_gate = AtomicU64::new(0);
        let foreign_gate = AtomicU64::new(super::EPOCH_GATE_CLOSING_BIT | 1);
        let closing = close_epoch_gate(&exact_gate).expect("close exact gate");
        let copied_epoch = closing.next_epoch();
        let copied_closing = super::EPOCH_GATE_CLOSING_BIT | copied_epoch;
        let copied_closed = super::EPOCH_GATE_CLOSED_BIT | copied_epoch;
        if foreign_gate
            .compare_exchange(
                copied_closing,
                copied_closed,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            panic!("forgeable epoch scalar closed a foreign gate");
        }
        closing.cancel().expect("cancel exact gate");
    });
}
