use crate::flow_state::session_authority::SessionPoolTxLifecycleV1;
use crate::flow_state::session_authority::state::ReserveCandidateRestartEvidenceV1;
use crate::net::framing_shim::{ChallengeControl, RejectedFrameEvidence, SessionKey};
use std::num::NonZeroU64;
use std::time::{Duration, Instant};

#[test]
#[doc = "pkthere-miri|Reserve candidate ManuallyDrop custody installs restarts retires and returns its exact permit and control owner once|pkthere|--bin|pkthere|net::flow_state::session_authority::state_miri_tests::reserve_candidate_normal_terminals_transfer_exact_pool_permit_and_control_once"]
fn reserve_candidate_normal_terminals_transfer_exact_pool_permit_and_control_once() {
    let mut owner = SessionPoolTxLifecycleV1::new(2);
    let initial_control_count = owner.pool.control_send_pool.len();
    let now = Instant::now();
    let deadline = now + Duration::from_secs(1);
    let candidate_key = SessionKey::fresh_initial().expect("initial candidate key");
    let control = owner
        .pool
        .take_control_send(now, deadline)
        .expect("exact control owner");
    owner
        .pool
        .begin_reserve_candidate_admission()
        .expect("exact reserve permit")
        .prepare(2002, candidate_key, None, now, control)
        .install();

    let replacement = SessionKey::fresh_initial().expect("replacement candidate key");
    let challenge = ChallengeControl::new(
        2002,
        NonZeroU64::new(7).expect("nonzero challenge"),
        None,
        RejectedFrameEvidence::Negotiate {
            candidate: candidate_key,
            sequence: 0,
        },
        replacement,
    )
    .expect("valid challenge control");
    owner
        .pool
        .begin_reserve_candidate_terminal()
        .expect("exact terminal owner")
        .prepare_restart(ReserveCandidateRestartEvidenceV1::new(
            2002,
            replacement,
            challenge,
            now,
            deadline,
        ))
        .expect("prepared exact restart")
        .install();

    assert!(owner.pool.has_live_reserve_candidate());
    owner
        .pool
        .begin_reserve_candidate_terminal()
        .expect("restarted terminal owner")
        .retire()
        .terminal_discard();
    assert!(!owner.pool.has_live_reserve_candidate());
    assert!(owner.pool.reserve_candidate_permit.is_some());
    assert_eq!(owner.pool.control_send_pool.len(), initial_control_count);
}
