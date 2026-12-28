use super::FlowRuntimeStateV1;
use crate::allocation_test_support::count_allocations;
use crate::cli::WorkerFlowMode::SharedFlow;
use crate::flow_state::tests::ControlTransactionKeyV1;
use crate::flow_state::tests::FlowReaderLane;
use crate::flow_state::tests::observations::RetainedControlObservationV1;
use crate::flow_state::tests::observations::receive_control_observation_fixture_v1;
use crate::flow_state::tests::observations::test_support::into_retained;
use crate::net::framing_shim::SessionId;
use crate::net::payload::IcmpPayloadMeta;
use std::time::Instant;

#[test]
fn polling_without_control_clears_exactly_once_and_allows_the_next_receive() {
    let state = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1);
    assert!(
        super::publish_control_observation_fixture_v1(&state, 0, false, Instant::now(), None,)
            .expect("finish non-control receive")
            .is_none()
    );
    assert_eq!(state.control_observation_count_for_tests(), 0);

    assert!(
        super::publish_control_observation_fixture_v1(&state, 0, false, Instant::now(), None,)
            .expect("the cleared lane must accept and terminalize the next receive")
            .is_none()
    );
    assert_eq!(state.control_observation_count_for_tests(), 0);
}

#[test]
#[doc = "pkthere-evidence|observation-abandonment-successor-exclusion-native|CONTROL-OBSERVATION-TRANSACTION-001|production-core|native|net::flow_state::tests::observation_tests::abandoned_polling_observation_retains_the_lane_and_excludes_a_successor"]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-observations-pollingcontrolobservation-drop|drop"]
fn abandoned_polling_observation_retains_the_lane_and_excludes_a_successor() {
    let state = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1);
    let abandoned: super::PollingControlObservationV1<'_> = state
        .reserve_control_observation(0, state.flow_epoch(), false)
        .expect("first observation");
    let ((), abandonment_allocations) = count_allocations(|| drop(abandoned));
    assert_eq!(abandonment_allocations, 0);

    assert_eq!(state.control_observation_count_for_tests(), 1);
    assert!(
        state
            .reserve_control_observation(0, state.flow_epoch(), false)
            .is_err(),
        "abandonment must never look like a successful clear to a successor"
    );
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-observations-receivedcontrolobservation-drop|drop"]
fn abandoned_received_observation_allocates_nothing_and_retains_the_exact_lane() {
    let state = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1);
    let received: super::ReceivedControlObservationV1<'_> =
        receive_control_observation_fixture_v1(&state, 0, false, Instant::now())
            .expect("received observation owner");
    let ((), allocations) = count_allocations(|| drop(received));
    assert_eq!(allocations, 0);
    assert_eq!(state.control_observation_count_for_tests(), 1);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-observations-controlobservationguard-drop|drop"]
fn abandoned_observed_guard_allocates_nothing_and_retains_the_exact_lane() {
    let state = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1);
    let session = SessionId::new(920).expect("observation session");
    let guard: super::ControlObservationGuardV1<'_> =
        super::publish_control_observation_fixture_v1(
            &state,
            0,
            false,
            Instant::now(),
            Some(ControlTransactionKeyV1::new(
                state.flow_epoch(),
                false,
                None,
                IcmpPayloadMeta::new(1, 1, 0, session, None),
            )),
        )
        .expect("publish observation")
        .expect("observed guard");
    let ((), allocations) = count_allocations(|| drop(guard));
    assert_eq!(allocations, 0);
    assert_eq!(state.control_observation_count_for_tests(), 1);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-observations-retainedcontrolobservation-drop|drop"]
fn abandoned_retained_observation_allocates_nothing_and_retains_the_exact_lane() {
    let state = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1);
    let session = SessionId::new(921).expect("observation session");
    let guard = super::publish_control_observation_fixture_v1(
        &state,
        0,
        false,
        Instant::now(),
        Some(ControlTransactionKeyV1::new(
            state.flow_epoch(),
            false,
            None,
            IcmpPayloadMeta::new(1, 1, 0, session, None),
        )),
    )
    .expect("publish observation")
    .expect("observed guard");
    let retained: RetainedControlObservationV1<'_> = into_retained(guard);
    let ((), allocations) = count_allocations(|| drop(retained));
    assert_eq!(allocations, 0);
    assert_eq!(state.control_observation_count_for_tests(), 1);
}

#[test]
#[doc = "pkthere-evidence|observation-terminal-no-allocation-native|CONTROL-OBSERVATION-TRANSACTION-001|production-core|native|net::flow_state::tests::observation_tests::observation_release_and_occupied_failure_do_not_allocate"]
#[doc = "pkthere-allocation-supplement|control-observation-release-v1"]
fn observation_release_and_occupied_failure_do_not_allocate() {
    let state = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1);
    let session = SessionId::new(919).expect("observation session");
    let guard = super::publish_control_observation_fixture_v1(
        &state,
        0,
        false,
        Instant::now(),
        Some(ControlTransactionKeyV1::new(
            state.flow_epoch(),
            false,
            None,
            IcmpPayloadMeta::new(1, 1, 0, session, None),
        )),
    )
    .expect("publish observation")
    .expect("exact observation guard");
    let (released, release_allocations) = count_allocations(|| guard.release_unhandled());
    released.expect("explicit observation release");
    assert_eq!(release_allocations, 0);

    let abandoned = state
        .reserve_control_observation(0, state.flow_epoch(), false)
        .expect("reserve abandoned owner");
    drop(abandoned);
    let (occupied, failure_allocations) =
        count_allocations(|| state.reserve_control_observation(0, state.flow_epoch(), false));
    let Err(occupied) = occupied else {
        panic!("occupied observation lane admitted a successor");
    };
    assert_eq!(occupied.kind(), std::io::ErrorKind::WouldBlock);
    assert_eq!(failure_allocations, 0);
}

#[test]
#[cfg(not(miri))]
#[doc = "pkthere-allocation-supplement|worker-capability-fixed-failures-v1"]
fn worker_capability_fixed_failures_construct_and_drop_without_allocation() {
    let state = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1);
    let invalid_lane = FlowReaderLane::for_worker(1, SharedFlow);
    let (observation_failure_kind, observation_allocations) = count_allocations(|| {
        let Err(error) = state.reserve_control_observation(1, state.flow_epoch(), false) else {
            panic!("out-of-range observation lane must fail");
        };
        let kind = error.kind();
        drop(error);
        kind
    });
    assert_eq!(observation_failure_kind, std::io::ErrorKind::InvalidInput);
    assert_eq!(observation_allocations, 0);

    let (wake_failure_kind, wake_failure_allocations) = count_allocations(|| {
        let Err(error) = state.register_worker_command_wake(invalid_lane) else {
            panic!("out-of-range wake lane must fail before socket construction");
        };
        let kind = error.kind();
        drop(error);
        kind
    });
    assert_eq!(wake_failure_kind, std::io::ErrorKind::InvalidInput);
    assert_eq!(wake_failure_allocations, 0);

    let lane = FlowReaderLane::for_worker(0, SharedFlow);
    let _registered = state
        .register_worker_command_wake(lane)
        .expect("install first fixed wake owner");
    let (duplicate_kind, duplicate_allocations) = count_allocations(|| {
        let Err(error) = state.register_worker_command_wake(lane) else {
            panic!("second wake owner must be rejected");
        };
        let kind = error.kind();
        drop(error);
        kind
    });
    assert_eq!(duplicate_kind, std::io::ErrorKind::AlreadyExists);
    assert_eq!(duplicate_allocations, 0);
}

#[test]
#[cfg(not(miri))]
fn observation_cleanup_invalidates_only_the_control_deadline() {
    let state = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1);
    let wake = state
        .register_worker_command_wake(FlowReaderLane::for_worker(0, SharedFlow))
        .expect("install state-owned maintenance wake");
    let flow_read = state
        .try_topology_read(FlowReaderLane::for_worker(0, SharedFlow))
        .expect("acquire flow read permit");
    let maintenance_epoch = state
        .maintenance_epoch
        .load(std::sync::atomic::Ordering::Acquire);

    assert!(
        super::publish_control_observation_fixture_v1(&state, 0, false, Instant::now(), None,)
            .expect("explicit non-control receive terminal")
            .is_none()
    );
    flow_read.release();

    assert!(
        state
            .maintenance_epoch
            .load(std::sync::atomic::Ordering::Acquire)
            > maintenance_epoch,
        "observation cleanup must invalidate the control-owned deadline"
    );

    let mut byte = [0_u8; 1];
    let error = wake
        .receiver()
        .recv(&mut byte)
        .expect_err("deadline invalidation must not broadcast a worker wake");
    assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
}
