//! Callback-free arithmetic for ideal absolute deadline timelines.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AbsoluteDeadlineErrorV1 {
    ZeroRate,
    Exhausted,
}

/// An ideal rational timeline whose deadlines never drift with observation.
///
/// Deadline `n` is `origin + floor(n * numerator / denominator)`. Owners keep
/// their own domain clock and use this core only for checked timeline math.
#[derive(Clone, Copy, Debug)]
pub(crate) struct AbsoluteDeadlineCoreV1 {
    origin: u64,
    numerator: u64,
    denominator: u64,
    next_index: u64,
}

impl AbsoluteDeadlineCoreV1 {
    pub(crate) fn new(
        origin: u64,
        numerator: u64,
        denominator: u64,
        next_index: u64,
    ) -> Result<Self, AbsoluteDeadlineErrorV1> {
        if numerator == 0 || denominator == 0 {
            return Err(AbsoluteDeadlineErrorV1::ZeroRate);
        }
        let core = Self {
            origin,
            numerator,
            denominator,
            next_index,
        };
        core.deadline(next_index)?;
        Ok(core)
    }

    pub(crate) const fn next_index(&self) -> u64 {
        self.next_index
    }

    pub(crate) fn next_deadline(&self) -> Result<u64, AbsoluteDeadlineErrorV1> {
        self.deadline(self.next_index)
    }

    pub(crate) fn deadline(&self, index: u64) -> Result<u64, AbsoluteDeadlineErrorV1> {
        let offset = u128::from(index)
            .checked_mul(u128::from(self.numerator))
            .ok_or(AbsoluteDeadlineErrorV1::Exhausted)?
            / u128::from(self.denominator);
        let deadline = u128::from(self.origin)
            .checked_add(offset)
            .ok_or(AbsoluteDeadlineErrorV1::Exhausted)?;
        u64::try_from(deadline).map_err(|_| AbsoluteDeadlineErrorV1::Exhausted)
    }

    pub(crate) fn advance_by(&mut self, count: u64) -> Result<u64, AbsoluteDeadlineErrorV1> {
        let next = self
            .next_index
            .checked_add(count)
            .ok_or(AbsoluteDeadlineErrorV1::Exhausted)?;
        self.deadline(next)?;
        self.next_index = next;
        Ok(next)
    }

    pub(crate) fn seek_to(&mut self, index: u64) -> Result<(), AbsoluteDeadlineErrorV1> {
        self.deadline(index)?;
        self.next_index = index;
        Ok(())
    }

    /// Advances directly to the first ideal deadline strictly after `now`.
    pub(crate) fn skip_past(&mut self, now: u64) -> Result<u64, AbsoluteDeadlineErrorV1> {
        if self.next_deadline()? > now || now < self.origin {
            return Ok(self.next_index);
        }
        let elapsed = u128::from(now - self.origin);
        let candidate = elapsed
            .checked_mul(u128::from(self.denominator))
            .ok_or(AbsoluteDeadlineErrorV1::Exhausted)?
            / u128::from(self.numerator);
        let mut index = u64::try_from(candidate)
            .map_err(|_| AbsoluteDeadlineErrorV1::Exhausted)?
            .checked_add(1)
            .ok_or(AbsoluteDeadlineErrorV1::Exhausted)?
            .max(self.next_index);
        while self.deadline(index)? <= now {
            index = index
                .checked_add(1)
                .ok_or(AbsoluteDeadlineErrorV1::Exhausted)?;
        }
        self.next_index = index;
        Ok(index)
    }
}

#[cfg(test)]
mod tests {
    use super::{AbsoluteDeadlineCoreV1, AbsoluteDeadlineErrorV1};

    #[test]
    fn rational_deadlines_do_not_accumulate_rounding_drift() {
        let mut core =
            AbsoluteDeadlineCoreV1::new(0, 1_000_000_000, 3, 0).expect("rational timeline");
        assert_eq!(core.next_deadline(), Ok(0));
        core.advance_by(1).expect("second deadline");
        assert_eq!(core.next_deadline(), Ok(333_333_333));
        core.advance_by(2).expect("fourth deadline");
        assert_eq!(core.next_deadline(), Ok(1_000_000_000));
    }

    #[test]
    fn late_owner_skips_to_first_future_ideal_deadline() {
        let mut core = AbsoluteDeadlineCoreV1::new(0, 1_000, 3, 0).expect("timeline");
        assert_eq!(core.skip_past(666), Ok(3));
        assert_eq!(core.next_deadline(), Ok(1_000));
    }

    #[test]
    fn deadline_exhaustion_is_typed() {
        let result = AbsoluteDeadlineCoreV1::new(u64::MAX, u64::MAX, 1, 1);
        assert!(matches!(result, Err(AbsoluteDeadlineErrorV1::Exhausted)));
    }
}
