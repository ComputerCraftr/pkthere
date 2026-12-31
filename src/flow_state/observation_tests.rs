use super::{FlowReaderLane, FlowRuntimeState};
use crate::cli::WorkerFlowMode;
use std::io::ErrorKind;
use std::sync::atomic::Ordering;
use std::time::Instant;

#[doc = "evidence: observation-poll-clear"]
#[test]
fn polling_without_control_clears_exactly_once_and_allows_the_next_receive() {
    let state = FlowRuntimeState::with_session_pool_size_and_reader_lanes(1, 1);
    let reservation = state
        .reserve_control_observation(0, state.flow_epoch(), false)
        .expect("reserve polling observation")
        .observe(Instant::now());

    assert!(
        reservation
            .finish(None)
            .expect("finish non-control receive")
            .is_none()
    );
    assert_eq!(state.control_observation_count_for_tests(), 0);

    let next = state
        .reserve_control_observation(0, state.flow_epoch(), false)
        .expect("the cleared lane must accept the next receive");
    drop(next);
    assert_eq!(state.control_observation_count_for_tests(), 0);
}

#[test]
fn unpublished_receive_cannot_feed_udp_wakes_back_into_raw_capture() {
    let state = FlowRuntimeState::with_session_pool_size_and_reader_lanes(1, 1);
    let wake = state
        .register_maintenance_wake(FlowReaderLane::for_worker(0, WorkerFlowMode::SharedFlow))
        .expect("register receive worker");
    let epoch = state.maintenance_epoch.load(Ordering::Acquire);

    // Cover both stale readiness and a successful recv rejected before
    // publication (including a captured UDP wake). Neither blocked expiry.
    for received in [false, true] {
        let pending = state
            .reserve_control_observation(0, state.flow_epoch(), true)
            .expect("reacquire the same polling lane");
        if received {
            drop(pending.observe(Instant::now()));
        } else {
            drop(pending);
        }
        assert_eq!(state.control_observation_count_for_tests(), 0);
        assert_eq!(state.maintenance_epoch.load(Ordering::Acquire), epoch);
        assert_eq!(
            wake.receiver()
                .recv(&mut [0; 1])
                .expect_err("an unpublished observation cannot generate UDP traffic")
                .kind(),
            ErrorKind::WouldBlock
        );
    }
}
