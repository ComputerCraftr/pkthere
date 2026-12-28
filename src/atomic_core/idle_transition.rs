use super::MonotonicClockV1;

/// Non-fabricable evidence that a deadline predicate was revalidated after
/// admission closed and every previously admitted reader drained.
pub(crate) struct RevalidatedDeadlineV1<I> {
    sampled_at: I,
}

impl<I: Copy> RevalidatedDeadlineV1<I> {
    pub(crate) const fn sampled_at(&self) -> I {
        self.sampled_at
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum IdleTransitionAttempt<A> {
    NotDue,
    Cancelled,
    Authorized(A),
}

/// Backend operations whose order is owned by [`attempt_idle_transition`].
pub(crate) trait IdleTransitionBackend {
    type Reservation;
    type Authorization;
    type Error;
    type Instant: Copy;

    fn tentative_timeout(&mut self, now: Self::Instant) -> Result<bool, Self::Error>;
    fn reserve_and_drain(&mut self) -> Result<Self::Reservation, Self::Error>;
    fn revalidate_after_drain(
        &mut self,
        reservation: &Self::Reservation,
        now: Self::Instant,
    ) -> Result<bool, Self::Error>;

    /// Mints the backend's sealed authorization only after the core has
    /// completed the post-drain predicate revalidation. Runtime callers never
    /// receive a loose reservation plus a caller-selected clock sample.
    fn authorize(
        self,
        reservation: Self::Reservation,
        deadline: RevalidatedDeadlineV1<Self::Instant>,
    ) -> Self::Authorization;
}

/// Complete timeout-decision protocol used by production and Loom.
pub(crate) fn attempt_idle_transition<Clock, Backend>(
    clock: &Clock,
    mut backend: Backend,
) -> Result<IdleTransitionAttempt<Backend::Authorization>, Backend::Error>
where
    Clock: MonotonicClockV1<Instant = Backend::Instant>,
    Backend: IdleTransitionBackend,
{
    if !backend.tentative_timeout(clock.sample())? {
        return Ok(IdleTransitionAttempt::NotDue);
    }
    let reservation = backend.reserve_and_drain()?;
    let authorized_at = clock.sample();
    if backend.revalidate_after_drain(&reservation, authorized_at)? {
        Ok(IdleTransitionAttempt::Authorized(backend.authorize(
            reservation,
            RevalidatedDeadlineV1 {
                sampled_at: authorized_at,
            },
        )))
    } else {
        drop(reservation);
        Ok(IdleTransitionAttempt::Cancelled)
    }
}
