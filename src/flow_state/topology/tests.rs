use super::{
    DEFAULT_FLOW_READER_LANES, FlowReaderLane, FlowTopologyError, FlowTopologyReadPermitV1,
    FlowTopologyV1, FlowTopologyWriteTransactionV1, ParkedFlowTopologyPublicationV1,
    TransitionPhase,
};
use crate::allocation_test_support::count_allocations;
use crate::flow_state::FlowRuntimeStateV1;
use crate::runtime_support::FailureClass;
use crate::test_timing::RUNTIME_READINESS_WAIT;
use crate::test_timing::SHORT_CONTENTION_WAIT;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

#[test]
fn worker_lane_mapping_preserves_direction_for_every_flow_mode() {
    assert_eq!(
        FlowReaderLane::for_worker(8, crate::cli::WorkerFlowMode::SharedFlow).index(),
        8
    );
    assert_eq!(
        FlowReaderLane::for_worker(8, crate::cli::WorkerFlowMode::SingleFlow).index(),
        0
    );
    assert_eq!(
        FlowReaderLane::for_worker(9, crate::cli::WorkerFlowMode::SingleFlow).index(),
        1
    );
}

#[test]
fn topology_error_classification_is_exhaustive() {
    for error in [FlowTopologyError::Busy, FlowTopologyError::TimedOut] {
        assert_eq!(error.class(), FailureClass::RetryableContention);
    }
    assert_eq!(
        FlowTopologyError::QueueFull.class(),
        FailureClass::OperationFailed
    );
    assert_eq!(FlowTopologyError::Shutdown.class(), FailureClass::Shutdown);
    for error in [
        FlowTopologyError::ReaderCountExhausted,
        FlowTopologyError::EpochExhausted,
        FlowTopologyError::TokenExhausted,
        FlowTopologyError::OwnershipLost,
        FlowTopologyError::ForeignReceipt,
        FlowTopologyError::AlreadyCommitted,
        FlowTopologyError::Poisoned,
    ] {
        assert_eq!(error.class(), FailureClass::FatalInvariant);
    }
}

#[test]
fn rollback_advances_epoch_and_invalidates_old_reader() {
    let coordinator = FlowTopologyV1::with_reader_lanes(DEFAULT_FLOW_READER_LANES);
    let reader: FlowTopologyReadPermitV1<'_> = coordinator
        .try_read_lane(FlowReaderLane::new(0))
        .expect("initial reader");
    let epoch = reader.transaction_epoch();
    reader.release();
    coordinator
        .reserve_until(Instant::now() + RUNTIME_READINESS_WAIT)
        .expect("writer")
        .rollback()
        .expect("rollback");
    let next = coordinator
        .try_read_lane(FlowReaderLane::new(0))
        .expect("reader after rollback");
    assert_eq!(next.transaction_epoch(), epoch + 1);
    next.release();
}

#[test]
#[doc = "pkthere-miri|Flow topology normal publication releases its coordinator and writer reservation exactly once|pkthere|--bin|pkthere|net::flow_state::topology::tests::committed_session_requires_matching_receipt"]
fn committed_session_requires_matching_receipt() {
    let coordinator = FlowTopologyV1::with_reader_lanes(DEFAULT_FLOW_READER_LANES);
    let writer = coordinator
        .reserve_until(Instant::now() + RUNTIME_READINESS_WAIT)
        .expect("writer");
    writer
        .prepare_for_session_commit()
        .expect("prepare")
        .commit_session(1, 2)
        .expect("commit session")
        .publish()
        .expect("publish");
}

#[test]
#[doc = "pkthere-evidence|parked-flow-contender-release-native|FLOW-TOPOLOGY-TYPESTATE-001|production-core|native|net::flow_state::topology::tests::parked_publication_contender_releases_fifo_without_poisoning_owner"]
fn parked_publication_contender_releases_fifo_without_poisoning_owner() {
    let coordinator = Arc::new(FlowTopologyV1::with_reader_lanes(DEFAULT_FLOW_READER_LANES));
    let runtime = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(
        1,
        DEFAULT_FLOW_READER_LANES,
    );
    let parked = coordinator
        .try_reserve_owned_with_runtime_wake(&runtime)
        .expect("reserve publication owner")
        .prepare_for_session_commit()
        .expect("prepare publication owner")
        .commit_session(0, 1)
        .expect("commit publication owner")
        .park_for_worker_publication()
        .expect("park publication owner");

    assert!(matches!(
        coordinator.try_reserve_owned_with_runtime_wake(&runtime),
        Err(FlowTopologyError::Busy)
    ));
    parked
        .publish()
        .expect("original parked owner publishes after contender cancellation");
    coordinator
        .try_reserve_owned_with_runtime_wake(&runtime)
        .expect("later writer proves FIFO remains usable")
        .rollback()
        .expect("later writer releases normally");
}

#[test]
#[doc = "pkthere-allocation-evidence|flow-topology-parked-abandonment-v1|drop"]
fn abandoned_parked_publication_keeps_committed_gate_closed() {
    let coordinator = FlowTopologyV1::with_reader_lanes(DEFAULT_FLOW_READER_LANES);
    let parked: ParkedFlowTopologyPublicationV1<'_> = coordinator
        .reserve_until(Instant::now() + RUNTIME_READINESS_WAIT)
        .expect("writer")
        .prepare_for_session_commit()
        .expect("prepare")
        .commit_session(0, 1)
        .expect("commit")
        .park_for_worker_publication()
        .expect("park");
    let (_, allocations) = count_allocations(|| drop(parked));
    assert_eq!(allocations, 0);
    assert!(coordinator.admission_closed_for_test());
    assert!(coordinator.corrupted.load(Ordering::Acquire));
    assert!(matches!(
        coordinator.try_read_lane(FlowReaderLane::new(0)),
        Err(FlowTopologyError::Poisoned | FlowTopologyError::Busy)
    ));
}

#[test]
#[doc = "pkthere-evidence|flow-topology-armed-drop-retains-owner|FLOW-TOPOLOGY-TYPESTATE-001|production-core|native|net::flow_state::topology::tests::armed_writer_drop_is_allocation_free_and_retains_every_bound_arc_owner"]
#[doc = "pkthere-allocation-evidence|flow-topology-writer-abandonment-v1|drop"]
fn armed_writer_drop_is_allocation_free_and_retains_every_bound_arc_owner() {
    let coordinator = Arc::new(FlowTopologyV1::with_reader_lanes(DEFAULT_FLOW_READER_LANES));
    let runtime = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(
        1,
        DEFAULT_FLOW_READER_LANES,
    );
    let writer: FlowTopologyWriteTransactionV1<'static> = coordinator
        .try_reserve_owned_with_runtime_wake(&runtime)
        .expect("reserve armed topology writer");
    let retained_owner_count = Arc::strong_count(&coordinator);

    let (_, allocations) = count_allocations(|| drop(writer));

    assert_eq!(
        allocations, 0,
        "armed Drop must publish only fixed evidence"
    );
    assert_eq!(
        Arc::strong_count(&coordinator),
        retained_owner_count,
        "armed Drop must retain both the transaction owner and its bound gate owner"
    );
    assert!(coordinator.admission_closed_for_test());
    assert!(matches!(
        coordinator.try_read_lane(FlowReaderLane::new(0)),
        Err(FlowTopologyError::Poisoned | FlowTopologyError::Busy)
    ));
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-topology-flowtopologyreadpermit-drop|drop"]
fn armed_reader_drop_is_allocation_free_and_retains_its_exact_lane_authority() {
    let coordinator = FlowTopologyV1::with_reader_lanes(DEFAULT_FLOW_READER_LANES);
    let lane = FlowReaderLane::new(0);
    let reader: FlowTopologyReadPermitV1<'_> = coordinator
        .try_read_lane(lane)
        .expect("reserve exact topology read lane");

    let ((), allocations) = count_allocations(|| drop(reader));

    assert_eq!(allocations, 0, "armed Drop emits only fixed evidence");
    assert!(
        coordinator.try_read_lane(lane).is_err(),
        "armed Drop must retain rather than release the exact reader lane",
    );
}

#[test]
fn unwind_after_session_commit_never_reopens_flow_admission() {
    let coordinator = FlowTopologyV1::with_reader_lanes(DEFAULT_FLOW_READER_LANES);
    let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let committed = coordinator
            .reserve_until(Instant::now() + RUNTIME_READINESS_WAIT)
            .expect("writer")
            .prepare_for_session_commit()
            .expect("prepare")
            .commit_session(1, 2)
            .expect("commit irreversible session state");
        let _owned_until_unwind = committed;
        panic!("injected unwind after session commit");
    }));

    assert!(unwind.is_err());
    assert!(coordinator.admission_closed_for_test());
    assert!(matches!(
        coordinator.try_read_lane(FlowReaderLane::new(0)),
        Err(FlowTopologyError::Poisoned | FlowTopologyError::Busy)
    ));
}

#[test]
fn active_reader_drain_timeout_is_fail_closed() {
    let coordinator = Arc::new(FlowTopologyV1::with_reader_lanes(DEFAULT_FLOW_READER_LANES));
    let reader = coordinator
        .try_read_lane(FlowReaderLane::new(0))
        .expect("reader");
    let writer = Arc::clone(&coordinator);
    let result = std::thread::spawn(move || {
        writer
            .reserve_until(Instant::now() + SHORT_CONTENTION_WAIT)
            .map(|reservation| reservation.phase())
    })
    .join()
    .expect("join writer");
    assert!(matches!(result, Err(FlowTopologyError::Poisoned)));
    assert!(
        reader.is_current(),
        "an already-admitted reader retains authority until its bounded operation releases"
    );
    assert!(coordinator.admission_closed_for_test());
    assert!(matches!(
        coordinator.try_read_lane(FlowReaderLane::new(1)),
        Err(FlowTopologyError::Busy | FlowTopologyError::Poisoned)
    ));
    reader.release();
}

#[test]
#[doc = "pkthere-evidence|flow-reader-unwind-successor-exclusion|FLOW-LANE-ADMISSION-001|production-core|native|net::flow_state::topology::tests::unwinding_reader_retains_its_production_lane_and_excludes_a_successor"]
fn unwinding_reader_retains_its_production_lane_and_excludes_a_successor() {
    let coordinator = Arc::new(FlowTopologyV1::with_reader_lanes(DEFAULT_FLOW_READER_LANES));
    let panicking_coordinator = Arc::clone(&coordinator);
    let panicked = std::thread::spawn(move || {
        let _reader = panicking_coordinator
            .try_read_lane(FlowReaderLane::new(0))
            .expect("reader before unwind");
        panic!("exercise production read-lease unwind cleanup");
    })
    .join();
    assert!(panicked.is_err());

    assert!(matches!(
        coordinator.try_read_lane(FlowReaderLane::new(0)),
        Err(FlowTopologyError::OwnershipLost)
    ));
    assert!(matches!(
        coordinator.try_read_lane(FlowReaderLane::new(1)),
        Err(FlowTopologyError::Poisoned)
    ));
}

#[test]
fn admitted_reader_remains_authoritative_while_writer_drains() {
    let coordinator = Arc::new(FlowTopologyV1::with_reader_lanes(DEFAULT_FLOW_READER_LANES));
    let reader = coordinator
        .try_read_lane(FlowReaderLane::new(0))
        .expect("reader");
    let writer = Arc::clone(&coordinator);
    let writer_thread = std::thread::spawn(move || {
        let reservation = writer
            .reserve_until(Instant::now() + RUNTIME_READINESS_WAIT)
            .expect("writer drains after reader completes");
        reservation.rollback().expect("rollback")
    });
    let deadline = Instant::now() + RUNTIME_READINESS_WAIT;
    while !coordinator.admission_closed_for_test() {
        assert!(Instant::now() < deadline, "writer did not close admission");
        std::thread::yield_now();
    }
    assert!(
        reader.is_current(),
        "a reader admitted before closure remains valid until it releases its lane"
    );
    reader.release();
    writer_thread.join().expect("join writer");
}

#[test]
fn pending_writer_blocks_later_reader_without_serializing_existing_readers() {
    let coordinator = Arc::new(FlowTopologyV1::with_reader_lanes(3));
    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(2);
    let (first_release_tx, first_release_rx) = std::sync::mpsc::sync_channel(1);
    let (second_release_tx, second_release_rx) = std::sync::mpsc::sync_channel(1);
    let (released_tx, released_rx) = std::sync::mpsc::sync_channel(2);
    let first_coordinator = Arc::clone(&coordinator);
    let first_entered = entered_tx.clone();
    let first_released = released_tx.clone();
    let first_reader = std::thread::spawn(move || {
        let reader = first_coordinator
            .try_read_lane(FlowReaderLane::new(0))
            .expect("first reader");
        first_entered
            .send(reader.transaction_epoch())
            .expect("publish first reader");
        first_release_rx.recv().expect("release first reader");
        assert!(reader.is_current());
        reader.release();
        first_released.send(()).expect("first reader released");
    });
    let second_coordinator = Arc::clone(&coordinator);
    let second_reader = std::thread::spawn(move || {
        let reader = second_coordinator
            .try_read_lane(FlowReaderLane::new(1))
            .expect("second reader");
        entered_tx
            .send(reader.transaction_epoch())
            .expect("publish second reader");
        second_release_rx.recv().expect("release second reader");
        assert!(reader.is_current());
        reader.release();
        released_tx.send(()).expect("second reader released");
    });
    let first_epoch = entered_rx
        .recv_timeout(RUNTIME_READINESS_WAIT)
        .expect("first reader entered");
    let second_epoch = entered_rx
        .recv_timeout(RUNTIME_READINESS_WAIT)
        .expect("second reader entered");
    assert_eq!(first_epoch, second_epoch);

    let writer_coordinator = Arc::clone(&coordinator);
    let (completed_tx, completed_rx) = std::sync::mpsc::sync_channel(1);
    let writer = std::thread::spawn(move || {
        let reservation = writer_coordinator
            .reserve_until(Instant::now() + RUNTIME_READINESS_WAIT)
            .expect("writer drains admitted readers");
        reservation.rollback().expect("writer rollback");
        completed_tx.send(()).expect("publish writer completion");
    });

    let deadline = Instant::now() + RUNTIME_READINESS_WAIT;
    while !coordinator.admission_closed_for_test() {
        assert!(Instant::now() < deadline, "writer did not close admission");
        std::thread::yield_now();
    }
    assert!(matches!(
        coordinator.try_read_lane(FlowReaderLane::new(2)),
        Err(FlowTopologyError::Busy)
    ));
    assert!(
        completed_rx
            .recv_timeout(crate::test_timing::NO_PROGRESS_OBSERVATION_WAIT)
            .is_err(),
        "writer must wait for every admitted lane"
    );

    first_release_tx.send(()).expect("release first reader");
    released_rx
        .recv_timeout(RUNTIME_READINESS_WAIT)
        .expect("first reader exits");
    assert!(
        completed_rx
            .recv_timeout(crate::test_timing::NO_PROGRESS_OBSERVATION_WAIT)
            .is_err(),
        "one reader cannot release another reader's authority"
    );
    second_release_tx.send(()).expect("release second reader");
    released_rx
        .recv_timeout(RUNTIME_READINESS_WAIT)
        .expect("second reader exits");
    completed_rx
        .recv_timeout(RUNTIME_READINESS_WAIT)
        .expect("writer completes after all readers drain");
    first_reader.join().expect("join first reader");
    second_reader.join().expect("join second reader");
    writer.join().expect("join writer");

    let later = coordinator
        .try_read_lane(FlowReaderLane::new(2))
        .expect("later reader enters under fresh epoch");
    assert!(later.transaction_epoch() > 0);
    later.release();
}

#[test]
#[doc = "pkthere-evidence|flow-writer-fifo-progress|WRITER-PROGRESS-001|production-core|native|net::flow_state::topology::tests::competing_flow_writers_are_served_fifo_without_reader_barging"]
fn competing_flow_writers_are_served_fifo_without_reader_barging() {
    let coordinator = Arc::new(FlowTopologyV1::with_reader_lanes(2));
    let reader = coordinator
        .try_read_lane(FlowReaderLane::new(0))
        .expect("initial reader");
    let (acquired_tx, acquired_rx) = std::sync::mpsc::sync_channel(2);
    let (release_first_tx, release_first_rx) = std::sync::mpsc::sync_channel(1);

    let first_coordinator = Arc::clone(&coordinator);
    let first_acquired = acquired_tx.clone();
    let first = std::thread::spawn(move || {
        let reservation = first_coordinator
            .reserve_until(Instant::now() + RUNTIME_READINESS_WAIT)
            .expect("first FIFO writer");
        first_acquired.send(1).expect("publish first writer");
        release_first_rx.recv().expect("release first writer");
        reservation.rollback().expect("first writer rollback");
    });
    let deadline = Instant::now() + RUNTIME_READINESS_WAIT;
    while coordinator.pending_writers.load(Ordering::Acquire) != 1 {
        assert!(Instant::now() < deadline, "first writer did not queue");
        std::thread::yield_now();
    }

    let second_coordinator = Arc::clone(&coordinator);
    let second = std::thread::spawn(move || {
        let reservation = second_coordinator
            .reserve_until(Instant::now() + RUNTIME_READINESS_WAIT)
            .expect("second FIFO writer");
        acquired_tx.send(2).expect("publish second writer");
        reservation.rollback().expect("second writer rollback");
    });
    while coordinator.pending_writers.load(Ordering::Acquire) != 2 {
        assert!(Instant::now() < deadline, "second writer did not queue");
        std::thread::yield_now();
    }
    assert!(matches!(
        coordinator.try_read_lane(FlowReaderLane::new(1)),
        Err(FlowTopologyError::Busy)
    ));

    reader.release();
    assert_eq!(
        acquired_rx
            .recv_timeout(crate::test_timing::RUNTIME_READINESS_WAIT)
            .expect("first writer acquires"),
        1
    );
    assert!(
        acquired_rx
            .recv_timeout(crate::test_timing::NO_PROGRESS_OBSERVATION_WAIT)
            .is_err(),
        "second writer cannot pass the first FIFO owner"
    );
    release_first_tx.send(()).expect("release first writer");
    assert_eq!(
        acquired_rx
            .recv_timeout(crate::test_timing::RUNTIME_READINESS_WAIT)
            .expect("second writer acquires"),
        2
    );
    first.join().expect("join first writer");
    second.join().expect("join second writer");
}

#[test]
#[doc = "pkthere-evidence|flow-nonblocking-close-generation-guard|FLOW-TOPOLOGY-TYPESTATE-001|production-core|native|net::flow_state::topology::tests::nonblocking_writer_does_not_advance_snapshot_generation_while_a_reader_is_active"]
fn nonblocking_writer_does_not_advance_snapshot_generation_while_a_reader_is_active() {
    let coordinator = Arc::new(FlowTopologyV1::with_reader_lanes(1));
    let runtime = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1);
    let (acquired_tx, acquired_rx) = std::sync::mpsc::sync_channel(1);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
    let reader_coordinator = Arc::clone(&coordinator);
    let reader = std::thread::spawn(move || {
        let old_reader = reader_coordinator
            .try_read_lane(FlowReaderLane::new(0))
            .expect("old-generation reader");
        acquired_tx.send(()).expect("publish old reader");
        release_rx.recv().expect("release old reader");
        old_reader.release();
    });
    acquired_rx
        .recv_timeout(RUNTIME_READINESS_WAIT)
        .expect("old reader acquired");

    assert!(matches!(
        coordinator.try_reserve_with_runtime_wake(&runtime),
        Err(FlowTopologyError::Busy)
    ));
    assert!(matches!(
        coordinator.try_reserve_with_runtime_wake(&runtime),
        Err(FlowTopologyError::Busy)
    ));

    release_tx.send(()).expect("release old reader");
    reader.join().expect("join old reader");
    coordinator
        .try_reserve_with_runtime_wake(&runtime)
        .expect("writer after old-generation acknowledgement")
        .rollback()
        .expect("publish fresh generation");
    let current = coordinator
        .try_read_lane(FlowReaderLane::new(0))
        .expect("topology remains usable after cancelled close");
    assert_eq!(current.transaction_epoch(), 1);
    current.release();
}

#[test]
fn abandoning_irreversible_session_commit_poison_closes_barrier() {
    let coordinator = FlowTopologyV1::with_reader_lanes(DEFAULT_FLOW_READER_LANES);
    let writer = coordinator
        .reserve_until(Instant::now() + RUNTIME_READINESS_WAIT)
        .expect("writer");
    let committed = writer
        .prepare_for_session_commit()
        .expect("prepare")
        .commit_session(8, 9)
        .expect("commit session");
    drop(committed);
    assert!(matches!(
        coordinator.try_read_lane(FlowReaderLane::new(0)),
        Err(FlowTopologyError::Poisoned)
    ));
}

#[test]
fn readers_observe_complete_old_or_complete_new_topology() {
    let coordinator = FlowTopologyV1::with_reader_lanes(DEFAULT_FLOW_READER_LANES);
    let manager = AtomicU64::new(10);
    let session = AtomicU64::new(10);
    {
        let lease = coordinator
            .try_read_lane(FlowReaderLane::new(0))
            .expect("old reader");
        assert_eq!(
            (
                manager.load(Ordering::Acquire),
                session.load(Ordering::Acquire)
            ),
            (10, 10)
        );
        assert!(lease.is_current());
        lease.release();
    }

    let writer = coordinator
        .reserve_until(Instant::now() + RUNTIME_READINESS_WAIT)
        .expect("writer");
    manager.store(11, Ordering::Release);
    assert!(matches!(
        coordinator.try_read_lane(FlowReaderLane::new(0)),
        Err(FlowTopologyError::Busy)
    ));
    let prepared = writer
        .prepare_for_session_commit()
        .expect("prepare topology");
    session.store(11, Ordering::Release);
    prepared
        .commit_session(10, 11)
        .expect("session commit")
        .publish()
        .expect("publication");

    let lease = coordinator
        .try_read_lane(FlowReaderLane::new(0))
        .expect("new reader");
    assert_eq!(
        (
            manager.load(Ordering::Acquire),
            session.load(Ordering::Acquire)
        ),
        (11, 11)
    );
    assert!(lease.is_current());
    lease.release();
}

#[test]
fn skipped_transition_phase_poison_closes_barrier() {
    let coordinator = FlowTopologyV1::with_reader_lanes(DEFAULT_FLOW_READER_LANES);
    let mut writer = coordinator
        .reserve_until(Instant::now() + RUNTIME_READINESS_WAIT)
        .expect("writer");
    assert!(matches!(
        writer.advance_to(TransitionPhase::ManagerStatePrepared),
        Err(FlowTopologyError::OwnershipLost)
    ));
    drop(writer);
    assert!(matches!(
        coordinator.try_read_lane(FlowReaderLane::new(0)),
        Err(FlowTopologyError::Poisoned)
    ));
}
