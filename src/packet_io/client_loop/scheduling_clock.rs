//! The worker samples scheduling time internally; wire evidence keeps its own
//! actual clock samples at the syscall and diagnostic boundaries.
use crate::atomic_core::{MonotonicClockV1, SystemMonotonicClockV1};
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use std::time::{Duration, Instant};

/// A selected guard/freshness target is never reconstructed from a remaining
/// duration after releasing worker authority or yielding to the scheduler.
#[must_use]
pub(super) struct ClientReadinessDeadlineV1 {
    absolute: Instant,
}

impl ClientReadinessDeadlineV1 {
    pub(super) fn after_sample(sampled: Instant, budget: Duration) -> Self {
        Self {
            absolute: sampled.checked_add(budget).unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static("client readiness wait deadline overflow")
            }),
        }
    }

    pub(super) fn is_future(&self, sampled: Instant) -> bool {
        self.absolute > sampled
    }

    pub(super) fn into_wait(
        self,
        target: super::ClientWaitTargetV1,
    ) -> super::ClientReadinessWaitV1 {
        super::ClientReadinessWaitV1 {
            target,
            deadline: self.absolute,
        }
    }

    #[cfg(test)]
    pub(super) fn absolute_for_test(&self) -> Instant {
        self.absolute
    }
}

#[derive(Clone, Copy, Default)]
pub(in crate::net::packet_transaction) struct ClientSchedulingClockV1 {
    #[cfg(test)]
    controlled: Option<Instant>,
}

impl MonotonicClockV1 for ClientSchedulingClockV1 {
    type Instant = Instant;
    type Duration = Duration;

    fn sample(&self) -> Instant {
        #[cfg(test)]
        if let Some(now) = self.controlled {
            return now;
        }
        SystemMonotonicClockV1.sample()
    }

    fn checked_add(&self, instant: Instant, duration: Duration) -> Option<Instant> {
        SystemMonotonicClockV1.checked_add(instant, duration)
    }
}

#[cfg(test)]
impl ClientSchedulingClockV1 {
    pub(super) fn advance_for_model(&mut self, now: Instant) {
        assert!(self.controlled.is_none_or(|previous| now >= previous));
        self.controlled = Some(now);
    }
}

#[cfg(test)]
mod tests {
    use super::ClientSchedulingClockV1;
    use crate::atomic_core::MonotonicClockV1;
    use std::time::{Duration, Instant};

    #[test]
    fn production_clock_samples_actual_time_and_controlled_backend_advances_monotonically() {
        let before = Instant::now();
        let mut clock = ClientSchedulingClockV1::default();
        let sampled = clock.sample();
        assert!(sampled >= before && sampled <= Instant::now());
        clock.advance_for_model(before);
        assert_eq!(clock.sample(), before);
        let later = clock.checked_add(before, Duration::from_micros(1)).unwrap();
        clock.advance_for_model(later);
        assert_eq!(clock.sample(), later);
    }
}
