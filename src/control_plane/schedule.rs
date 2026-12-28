use crate::atomic_core::AbsoluteDeadlineCoreV1;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ControlPlaneScheduleErrorV1 {
    ClockBeforeEpoch,
    DeadlineExhausted,
}

/// UTC-aligned DNS deadline owner. The ideal schedule advances from the UTC
/// epoch and never from the time a delayed resolver happened to finish.
pub(super) struct DnsDeadlineOwnerV1 {
    core: AbsoluteDeadlineCoreV1,
}

impl DnsDeadlineOwnerV1 {
    pub(super) fn new(
        period: Duration,
        observed_utc_ns: u64,
    ) -> Result<Self, ControlPlaneScheduleErrorV1> {
        let period_ns = duration_ns(period)?;
        let mut core = AbsoluteDeadlineCoreV1::new(0, period_ns, 1, 0)
            .map_err(|_| ControlPlaneScheduleErrorV1::DeadlineExhausted)?;
        core.skip_past(observed_utc_ns)
            .map_err(|_| ControlPlaneScheduleErrorV1::DeadlineExhausted)?;
        Ok(Self { core })
    }

    /// Returns whether the current boundary was due, then advances directly to
    /// the first future ideal boundary. Delayed work is never caught up.
    pub(super) fn observe(
        &mut self,
        observed_utc_ns: u64,
    ) -> Result<bool, ControlPlaneScheduleErrorV1> {
        let due = self
            .core
            .next_deadline()
            .map_err(|_| ControlPlaneScheduleErrorV1::DeadlineExhausted)?
            <= observed_utc_ns;
        if due {
            self.core
                .skip_past(observed_utc_ns)
                .map_err(|_| ControlPlaneScheduleErrorV1::DeadlineExhausted)?;
        }
        Ok(due)
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(super) fn weakened_observe_without_coalescing_for_model(
        &self,
        observed_utc_ns: u64,
    ) -> Result<bool, ControlPlaneScheduleErrorV1> {
        Ok(self
            .core
            .next_deadline()
            .map_err(|_| ControlPlaneScheduleErrorV1::DeadlineExhausted)?
            <= observed_utc_ns)
    }

    pub(super) fn next_utc_ns(&self) -> Result<u64, ControlPlaneScheduleErrorV1> {
        self.core
            .next_deadline()
            .map_err(|_| ControlPlaneScheduleErrorV1::DeadlineExhausted)
    }
}

pub(super) struct ControlPlaneScheduleV1 {
    dns: Option<DnsDeadlineOwnerV1>,
}

#[must_use]
pub(super) struct ControlPlaneDueV1 {
    preparation: bool,
    wait_deadline: Option<Instant>,
}

impl ControlPlaneDueV1 {
    pub(super) const fn preparation_due(&self) -> bool {
        self.preparation
    }

    pub(super) const fn wait_deadline(&self) -> Option<Instant> {
        self.wait_deadline
    }
}

impl ControlPlaneScheduleV1 {
    pub(super) fn new(
        preparation_period: Option<Duration>,
    ) -> Result<Self, ControlPlaneScheduleErrorV1> {
        let utc = utc_ns()?;
        let dns = preparation_period
            .map(|period| DnsDeadlineOwnerV1::new(period, utc))
            .transpose()?;
        Ok(Self { dns })
    }

    pub(super) fn next(&mut self) -> Result<ControlPlaneDueV1, ControlPlaneScheduleErrorV1> {
        let monotonic = Instant::now();
        let utc = utc_ns()?;
        let preparation = match &mut self.dns {
            Some(dns) => dns.observe(utc)?,
            None => false,
        };
        let wait_deadline = match &self.dns {
            Some(dns) => {
                let remaining = dns
                    .next_utc_ns()?
                    .checked_sub(utc)
                    .ok_or(ControlPlaneScheduleErrorV1::DeadlineExhausted)?;
                Some(
                    monotonic
                        .checked_add(Duration::from_nanos(remaining))
                        .ok_or(ControlPlaneScheduleErrorV1::DeadlineExhausted)?,
                )
            }
            None => None,
        };
        Ok(ControlPlaneDueV1 {
            preparation,
            wait_deadline,
        })
    }
}

fn utc_ns() -> Result<u64, ControlPlaneScheduleErrorV1> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ControlPlaneScheduleErrorV1::ClockBeforeEpoch)?;
    duration_ns(duration)
}

fn duration_ns(duration: Duration) -> Result<u64, ControlPlaneScheduleErrorV1> {
    u64::try_from(duration.as_nanos()).map_err(|_| ControlPlaneScheduleErrorV1::DeadlineExhausted)
}
