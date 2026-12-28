#![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

use crate::atomic_core::{
    IdleTransitionAttempt, IdleTransitionBackend, LoomMonotonicClockV1, RevalidatedDeadlineV1,
    attempt_idle_transition,
};

#[must_use]
struct WeakenedIdleBackendV1 {
    activity_tick: u64,
    timeout_cutoff: u64,
}

#[must_use]
struct WeakenedIdleAuthorizationV1 {
    deadline: RevalidatedDeadlineV1<u64>,
}

impl IdleTransitionBackend for WeakenedIdleBackendV1 {
    type Reservation = ();
    type Authorization = WeakenedIdleAuthorizationV1;
    type Error = ();
    type Instant = u64;

    fn tentative_timeout(&mut self, now: u64) -> Result<bool, ()> {
        Ok(now >= self.timeout_cutoff && self.activity_tick <= self.timeout_cutoff)
    }

    fn reserve_and_drain(&mut self) -> Result<(), ()> {
        self.activity_tick = self.timeout_cutoff + 1;
        Ok(())
    }

    fn revalidate_after_drain(&mut self, _reservation: &(), _now: u64) -> Result<bool, ()> {
        Ok(true)
    }

    fn authorize(
        self,
        _reservation: (),
        deadline: RevalidatedDeadlineV1<u64>,
    ) -> WeakenedIdleAuthorizationV1 {
        WeakenedIdleAuthorizationV1 { deadline }
    }
}

#[test]
#[should_panic(expected = "weakened watchdog ignored activity published before reader drain")]
#[doc = "pkthere-evidence|watchdog-idle-revalidation-weakened|WATCHDOG-IDLE-DEADLINE-001|negative-control|loom|net::flow_state::tests::watchdog_negative_loom::weakened_watchdog_skips_post_drain_activity_revalidation"]
fn weakened_watchdog_skips_post_drain_activity_revalidation() {
    loom::model(|| {
        let result = attempt_idle_transition(
            &LoomMonotonicClockV1::new(15),
            WeakenedIdleBackendV1 {
                activity_tick: 10,
                timeout_cutoff: 15,
            },
        )
        .unwrap();
        let cancelled = match result {
            IdleTransitionAttempt::Cancelled => true,
            IdleTransitionAttempt::Authorized(authorization) => {
                assert_eq!(authorization.deadline.sampled_at(), 15);
                false
            }
            IdleTransitionAttempt::NotDue => false,
        };
        assert!(
            cancelled,
            "weakened watchdog ignored activity published before reader drain"
        );
    });
}
