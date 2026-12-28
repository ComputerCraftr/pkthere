#![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

use super::IcmpReplayWindowPlanV1;
use super::SessionId;
use super::replay_core::{
    REPLAY_BITS_PER_WORD, ReceiveReplayCoreV1, ReplayAdmissionV1, ReplayDrainPermitV1,
};
use super::sequence_error::validate_reply_lag;
use crate::atomic_core::close_epoch_gate;
use loom::sync::Arc;
use loom::sync::atomic::{AtomicU64, Ordering};
use loom::thread;
use pkthere_runtime_profile::{
    CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1, SYNC_PRE_SERVICE_CALIBRATION_V1,
};
use std::time::Duration;

fn delayed_reply_duplicate_schedule(lag_window: usize) {
    let rate = CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
    let horizon = SYNC_PRE_SERVICE_CALIBRATION_V1 + Duration::from_millis(1);
    let plan = IcmpReplayWindowPlanV1::for_synchronized_reply_horizon(rate, horizon)
        .expect("model response horizon is representable");
    let latest =
        u16::try_from(u128::from(rate) * SYNC_PRE_SERVICE_CALIBRATION_V1.as_millis() / 1_000)
            .expect("calibration sequence frontier");
    let session = SessionId::new(17).expect("model session");
    let replay = ReceiveReplayCoreV1::new(
        1,
        AtomicU64::new(0),
        AtomicU64::new(0),
        (0..plan.represented_sequences() / REPLAY_BITS_PER_WORD)
            .map(|_| AtomicU64::new(0))
            .collect::<Vec<_>>()
            .into_boxed_slice(),
    );
    let gate = AtomicU64::new(0);
    let closed = close_epoch_gate(&gate).unwrap().finish().unwrap();
    ReplayDrainPermitV1::from_closed_gate(&closed, &replay, 1)
        .unwrap()
        .bind_identity(session)
        .execute()
        .unwrap()
        .terminalize();
    assert_eq!(replay.admit(session, latest), ReplayAdmissionV1::Admitted);
    let replay = Arc::new(replay);
    let winners = Arc::new(AtomicU64::new(0));
    let mut joins = Vec::new();
    for _ in 0..2 {
        let replay = Arc::clone(&replay);
        let winners = Arc::clone(&winners);
        joins.push(thread::spawn(move || {
            if validate_reply_lag(latest, 0, lag_window).is_ok()
                && replay.admit(session, 0) == ReplayAdmissionV1::Admitted
            {
                winners.fetch_add(1, Ordering::Relaxed);
            }
        }));
    }
    for join in joins {
        join.join().unwrap();
    }
    assert_eq!(
        winners.load(Ordering::Relaxed),
        1,
        "exactly one still-fresh delayed reply must survive downstream calibration"
    );
    assert!(validate_reply_lag(latest, latest + 1, lag_window).is_err());
}

#[test]
#[doc = "pkthere-evidence|sync-calibration-delayed-reply-loom|ICMP-REPLAY-WINDOW-001|production-core|loom|net::flow_state::icmp_sequence::replay_horizon_loom::response_horizon_retains_one_delayed_duplicate_winner"]
fn response_horizon_retains_one_delayed_duplicate_winner() {
    loom::model(|| {
        let plan = IcmpReplayWindowPlanV1::for_synchronized_reply_horizon(
            CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1,
            SYNC_PRE_SERVICE_CALIBRATION_V1 + Duration::from_millis(1),
        )
        .unwrap();
        delayed_reply_duplicate_schedule(plan.maximum_reply_lag());
    });
}

#[test]
#[should_panic(
    expected = "exactly one still-fresh delayed reply must survive downstream calibration"
)]
#[doc = "pkthere-evidence|sync-calibration-quarter-second-window-weakened|ICMP-REPLAY-WINDOW-001|negative-control|loom|net::flow_state::icmp_sequence::replay_horizon_loom::quarter_second_window_loses_every_still_fresh_delayed_reply"]
fn quarter_second_window_loses_every_still_fresh_delayed_reply() {
    loom::model(|| {
        // The exact historical weakening: one quarter-second of rate-derived
        // lag, independent of the retained packet's response horizon.
        delayed_reply_duplicate_schedule(
            CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1 as usize / 4,
        );
    });
}
