/// Clock surface owned by lifecycle cores. Runtime callers cannot pass a
/// sampled instant or a precomputed timeout decision into those algorithms.
pub(crate) trait MonotonicClockV1 {
    type Instant: Copy + Ord;
    type Duration: Copy;

    fn sample(&self) -> Self::Instant;
    fn checked_add(
        &self,
        instant: Self::Instant,
        duration: Self::Duration,
    ) -> Option<Self::Instant>;
}

#[derive(Clone, Copy)]
pub(crate) struct SystemMonotonicClockV1;

impl MonotonicClockV1 for SystemMonotonicClockV1 {
    type Instant = std::time::Instant;
    type Duration = std::time::Duration;

    fn sample(&self) -> Self::Instant {
        std::time::Instant::now()
    }

    fn checked_add(
        &self,
        instant: Self::Instant,
        duration: Self::Duration,
    ) -> Option<Self::Instant> {
        instant.checked_add(duration)
    }
}

/// Absolute deadline whose clock sample remains internal to its owner.
pub(crate) struct MonotonicDeadlineV1<Clock>
where
    Clock: MonotonicClockV1,
{
    clock: Clock,
    deadline: Clock::Instant,
}

impl<Clock> MonotonicDeadlineV1<Clock>
where
    Clock: MonotonicClockV1,
{
    pub(crate) fn after(clock: Clock, duration: Clock::Duration) -> Self {
        let sampled = clock.sample();
        let deadline = clock.checked_add(sampled, duration).unwrap_or(sampled);
        Self { clock, deadline }
    }

    pub(crate) fn reached(&self) -> bool {
        self.clock.sample() >= self.deadline
    }

    pub(crate) const fn instant(&self) -> Clock::Instant {
        self.deadline
    }
}
