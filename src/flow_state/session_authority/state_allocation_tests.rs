use crate::allocation_test_support::count_allocations;
use crate::flow_state::session_authority::SessionPoolTxLifecycleV1;
use crate::flow_state::session_authority::state::{
    InFlightReserveCandidateV1, PreparedReserveCandidateRestartV1, PreparedReserveCandidateV1,
    ReserveCandidateRestartResolutionV1, ReserveCandidateTerminalV1, TerminalReserveCandidateV1,
    UpstreamSessionPool,
};
use crate::flow_state::session_authority::state_test_support::prepared_restart_for_allocation_test;
use crate::flow_state::take_retained_owner_v1;
use crate::net::framing_shim::SessionKey;
use std::mem::ManuallyDrop;
use std::time::{Duration, Instant};

fn candidate_key() -> SessionKey {
    SessionKey::fresh_initial().expect("reserve candidate key")
}

fn prepared_candidate(
    pool: &mut UpstreamSessionPool,
    now: Instant,
) -> PreparedReserveCandidateV1<'_> {
    let control = pool
        .take_control_send(now, now + Duration::from_secs(1))
        .expect("claim exact control-send owner");
    pool.begin_reserve_candidate_admission()
        .expect("claim exact reserve permit")
        .prepare(2002, candidate_key(), None, now, control)
}

fn installed_candidate(pool: &mut UpstreamSessionPool, now: Instant) {
    prepared_candidate(pool, now).install();
}

fn extract_terminal_candidate<'pool>(
    mut terminal: ReserveCandidateTerminalV1<'pool>,
) -> (&'pool mut UpstreamSessionPool, InFlightReserveCandidateV1) {
    terminal.terminal = true;
    let pool = take_retained_owner_v1(&mut terminal.pool, "test terminal pool owner");
    let owner = take_retained_owner_v1(&mut terminal.owner, "test terminal candidate owner");
    let TerminalReserveCandidateV1 {
        permit,
        candidate,
        publication_deadline,
    } = owner;
    (
        pool,
        InFlightReserveCandidateV1 {
            permit,
            candidate,
            publication_deadline,
        },
    )
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-session-authority-state-preparedreservecandidate-drop|drop"]
fn prepared_candidate_abandonment_retains_permit_and_control_without_allocation() {
    let mut owner = SessionPoolTxLifecycleV1::new(2);
    let control_count = owner.pool.control_send_pool.len();
    let prepared: PreparedReserveCandidateV1<'_> =
        prepared_candidate(&mut owner.pool, Instant::now());

    let ((), allocations) = count_allocations(|| drop(prepared));
    assert_eq!(allocations, 0, "prepared candidate Drop allocated");
    assert!(owner.pool.reserve_candidate_permit.is_none());
    assert!(!owner.pool.has_live_reserve_candidate());
    assert_eq!(owner.pool.control_send_pool.len(), control_count - 1);
    assert!(owner.pool.begin_reserve_candidate_admission().is_none());
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-hot-flow-state-session-authority-preparedreservecandidate-install|invoke"]
fn prepared_candidate_install_is_allocation_free() {
    let mut owner = SessionPoolTxLifecycleV1::new(2);
    let prepared: PreparedReserveCandidateV1<'_> =
        prepared_candidate(&mut owner.pool, Instant::now());
    let ((), allocations) = count_allocations(|| prepared.install());
    assert_eq!(allocations, 0);
    assert!(owner.pool.has_live_reserve_candidate());
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-session-authority-state-reservecandidateterminal-drop|drop"]
fn terminal_candidate_abandonment_retains_generation_and_control_without_allocation() {
    let mut owner = SessionPoolTxLifecycleV1::new(2);
    let control_count = owner.pool.control_send_pool.len();
    installed_candidate(&mut owner.pool, Instant::now());
    let terminal: ReserveCandidateTerminalV1<'_> = owner
        .pool
        .begin_reserve_candidate_terminal()
        .expect("claim terminal candidate");

    let ((), allocations) = count_allocations(|| drop(terminal));
    assert_eq!(allocations, 0, "terminal candidate Drop allocated");
    assert!(owner.pool.reserve_candidate_permit.is_none());
    assert!(!owner.pool.has_live_reserve_candidate());
    assert_eq!(owner.pool.control_send_pool.len(), control_count - 1);
    assert!(owner.pool.begin_reserve_candidate_admission().is_none());
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-session-authority-state-preparedreservecandidaterestart-drop|drop"]
fn prepared_restart_abandonment_retains_exact_candidate_without_allocation() {
    let mut owner = SessionPoolTxLifecycleV1::new(2);
    installed_candidate(&mut owner.pool, Instant::now());
    let terminal = owner
        .pool
        .begin_reserve_candidate_terminal()
        .expect("claim restart terminal");
    let (pool, candidate) = extract_terminal_candidate(terminal);
    let restart: PreparedReserveCandidateRestartV1<'_> =
        prepared_restart_for_allocation_test(pool, candidate);

    let ((), allocations) = count_allocations(|| drop(restart));
    assert_eq!(allocations, 0, "prepared restart Drop allocated");
    assert!(owner.pool.reserve_candidate_permit.is_none());
    assert!(!owner.pool.has_live_reserve_candidate());
    assert!(owner.pool.begin_reserve_candidate_admission().is_none());
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-hot-flow-state-session-authority-preparedreservecandidaterestart-install|invoke"]
fn prepared_restart_install_is_allocation_free() {
    let mut owner = SessionPoolTxLifecycleV1::new(2);
    installed_candidate(&mut owner.pool, Instant::now());
    let terminal = owner
        .pool
        .begin_reserve_candidate_terminal()
        .expect("claim restart terminal");
    let (pool, candidate) = extract_terminal_candidate(terminal);
    let restart: PreparedReserveCandidateRestartV1<'_> =
        prepared_restart_for_allocation_test(pool, candidate);
    let ((), allocations) = count_allocations(|| restart.install());
    assert_eq!(allocations, 0);
    assert!(owner.pool.has_live_reserve_candidate());
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-flow-state-session-authority-state-reservecandidaterestartresolution-drop|drop"]
fn restart_resolution_abandonment_retains_exact_candidate_without_allocation() {
    let mut owner = SessionPoolTxLifecycleV1::new(2);
    installed_candidate(&mut owner.pool, Instant::now());
    let candidate = owner
        .pool
        .upstream_reserve_handshake
        .take()
        .expect("take exact in-flight candidate");
    let resolution: ReserveCandidateRestartResolutionV1 =
        ReserveCandidateRestartResolutionV1::Rejected(ManuallyDrop::new(Some(candidate)));

    let ((), allocations) = count_allocations(|| drop(resolution));
    assert_eq!(allocations, 0, "restart resolution Drop allocated");
    assert!(owner.pool.reserve_candidate_permit.is_none());
    assert!(!owner.pool.has_live_reserve_candidate());
    assert!(owner.pool.begin_reserve_candidate_admission().is_none());
}
