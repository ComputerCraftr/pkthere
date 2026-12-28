use super::FlowRuntimeStateV1;
use crate::cli::MAX_ICMP_HANDSHAKE_TIMEOUT_SECS;
use crate::cli::WorkerFlowMode::SharedFlow;
use crate::control_plane::MaintenanceRepairPermitV1;
use crate::flow_state::FlowReaderLane;
use crate::flow_state::advance_nonwrapping_epoch;
use std::sync::atomic::Ordering;
use std::time::Instant;

#[test]
fn contended_writer_cannot_publish_snapshot_without_a_drained_topology_token() {
    let state = FlowRuntimeStateV1::new();
    let owner = state
        .try_reserve_client_flow()
        .expect("first writer owns the closed topology");
    let before = state.snapshot_identity_for_test();
    let contention = state.try_reserve_client_flow_until(Instant::now());
    assert!(matches!(
        contention,
        Err(crate::net::sock_mgr::transaction_lock::ReservationError::TimedOut)
    ));
    assert_eq!(
        state.snapshot_identity_for_test(),
        before,
        "a writer that never closed and drained the gate cannot reuse a snapshot slot"
    );
    owner
        .cancel_unpublished()
        .expect("owning writer publishes rollback before reopening");
}

pub(super) fn assert_maintenance_invalidation_stays_on_control_plane() {
    let state = FlowRuntimeStateV1::new();
    let wake = state
        .register_worker_command_wake(FlowReaderLane::for_worker(0, SharedFlow))
        .expect("create maintenance wake pair");

    state.invalidate_maintenance_schedule();
    state.invalidate_maintenance_schedule();
    let mut byte = [0_u8; 1];
    assert_eq!(
        wake.receiver()
            .recv(&mut byte)
            .expect_err("maintenance invalidation must not wake packet workers")
            .kind(),
        std::io::ErrorKind::WouldBlock
    );

    wake.drain().expect("drain wake pair");
    state
        .repair_maintenance_schedule_control_plane(MaintenanceRepairPermitV1::for_test())
        .expect("repair maintenance schedule");
    assert_eq!(
        state.maintenance_published_epoch.load(Ordering::Acquire),
        state.maintenance_epoch.load(Ordering::Acquire)
    );
    assert_eq!(
        state.maintenance_deadline_hint.load(Ordering::Acquire),
        crate::flow_state::NO_MAINTENANCE_DEADLINE
    );
    assert_eq!(
        state
            .control_plane_maintenance_deadline()
            .expect("read repaired control-plane deadline"),
        None
    );
}

#[test]
fn control_lease_epoch_exhaustion_never_wraps_or_reuses_a_token() {
    let mut epoch = u64::MAX - 1;
    let mut exhausted = false;
    advance_nonwrapping_epoch(&mut epoch, &mut exhausted);
    assert_eq!(epoch, u64::MAX);
    assert!(!exhausted);
    advance_nonwrapping_epoch(&mut epoch, &mut exhausted);
    assert_eq!(epoch, u64::MAX);
    assert!(exhausted);
}

#[cfg(not(miri))]
#[test]
fn maintenance_invalidation_does_not_broadcast_to_packet_workers() {
    assert_maintenance_invalidation_stays_on_control_plane();
}

#[test]
fn maintenance_epoch_exhaustion_fails_closed_without_wrapping() {
    assert_maintenance_epoch_exhaustion_is_terminal();
}

#[test]
fn maximum_handshake_retry_schedule_cannot_wrap_a_candidate_sequence() {
    assert_maximum_handshake_retry_schedule_is_nonwrapping();
}

pub(super) fn assert_maintenance_epoch_exhaustion_is_terminal() {
    let state = FlowRuntimeStateV1::new();
    state.maintenance_epoch.store(u64::MAX, Ordering::Release);

    state.invalidate_maintenance_schedule();

    assert_eq!(state.maintenance_epoch.load(Ordering::Acquire), u64::MAX);
    assert!(
        state
            .repair_maintenance_schedule_control_plane(
                crate::control_plane::MaintenanceRepairPermitV1::for_test(),
            )
            .is_err()
    );
    assert!(
        state.control_plane_maintenance_deadline().is_err(),
        "an invalid schedule must fail the control-plane deadline owner"
    );
}

pub(super) fn assert_maximum_handshake_retry_schedule_is_nonwrapping() {
    let attempts =
        pkthere_runtime_profile::IcmpReadyPublicationProtocolV1::maximum_handshake_retry_attempts(
            MAX_ICMP_HANDSHAKE_TIMEOUT_SECS,
        );
    assert_eq!(attempts, crate::flow_state::MAX_HANDSHAKE_RETRY_ATTEMPTS);
    assert!(
        attempts < u16::MAX as u32 + 1,
        "the maximum accepted handshake timeout must expire before sequence reuse"
    );
}
