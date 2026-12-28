use crate::atomic_core::AbsoluteDeadlineCoreV1;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum StatsDeadlineErrorV1 {
    ClockRegression,
    Exhausted,
}

/// Independent ideal render timeline owned only by the stats thread.
pub(super) struct StatsDeadlineOwnerV1 {
    origin: Instant,
    core: AbsoluteDeadlineCoreV1,
}

impl StatsDeadlineOwnerV1 {
    pub(super) fn new(origin: Instant, period: Duration) -> Result<Self, StatsDeadlineErrorV1> {
        let period_ns =
            u64::try_from(period.as_nanos()).map_err(|_| StatsDeadlineErrorV1::Exhausted)?;
        let core = AbsoluteDeadlineCoreV1::new(0, period_ns, 1, 1)
            .map_err(|_| StatsDeadlineErrorV1::Exhausted)?;
        Ok(Self { origin, core })
    }

    pub(super) fn observe(&mut self, now: Instant) -> Result<bool, StatsDeadlineErrorV1> {
        let elapsed = now
            .checked_duration_since(self.origin)
            .ok_or(StatsDeadlineErrorV1::ClockRegression)?;
        let tick =
            u64::try_from(elapsed.as_nanos()).map_err(|_| StatsDeadlineErrorV1::Exhausted)?;
        let due = self
            .core
            .next_deadline()
            .map_err(|_| StatsDeadlineErrorV1::Exhausted)?
            <= tick;
        if due {
            self.core
                .skip_past(tick)
                .map_err(|_| StatsDeadlineErrorV1::Exhausted)?;
        }
        Ok(due)
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(super) fn weakened_observe_without_skip_for_model(
        &self,
        now: Instant,
    ) -> Result<bool, StatsDeadlineErrorV1> {
        let elapsed = now
            .checked_duration_since(self.origin)
            .ok_or(StatsDeadlineErrorV1::ClockRegression)?;
        let tick =
            u64::try_from(elapsed.as_nanos()).map_err(|_| StatsDeadlineErrorV1::Exhausted)?;
        Ok(self
            .core
            .next_deadline()
            .map_err(|_| StatsDeadlineErrorV1::Exhausted)?
            <= tick)
    }

    pub(super) fn next_deadline(&self) -> Result<Instant, StatsDeadlineErrorV1> {
        self.origin
            .checked_add(Duration::from_nanos(
                self.core
                    .next_deadline()
                    .map_err(|_| StatsDeadlineErrorV1::Exhausted)?,
            ))
            .ok_or(StatsDeadlineErrorV1::Exhausted)
    }
}

#[cfg(test)]
mod tests {
    use super::StatsDeadlineOwnerV1;
    use std::time::{Duration, Instant};

    #[test]
    fn late_render_skips_to_next_ideal_deadline_without_drift() {
        let start = Instant::now();
        let mut owner =
            StatsDeadlineOwnerV1::new(start, Duration::from_secs(10)).expect("stats deadline");
        assert!(
            owner
                .observe(start + Duration::from_secs(35))
                .expect("late render")
        );
        assert_eq!(owner.next_deadline(), Ok(start + Duration::from_secs(40)));
    }
}
