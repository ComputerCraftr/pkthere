use super::{
    DueIcmpSlotV1, IcmpRealtimeExecutionDomainV1, IcmpRealtimeScheduleErrorV1,
    IcmpRealtimeScheduleV1,
};
#[cfg(not(test))]
use crate::authority::control_send_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
use crate::cli::WorkerFlowMode;
use std::time::Duration;
#[cfg(test)]
use std::time::Instant;

#[cfg(test)]
pub(crate) fn with_exhausted_preparation_miss_evidence(
    mut schedule: IcmpRealtimeScheduleV1,
) -> IcmpRealtimeScheduleV1 {
    schedule.evidence.preparation_misses = u64::MAX;
    schedule
}

#[derive(Clone, Copy)]
#[must_use]
pub(super) struct IcmpOwnerSlotAssignmentV1 {
    residue: u64,
    stride: u64,
}

impl IcmpOwnerSlotAssignmentV1 {
    pub(super) const fn new(mode: WorkerFlowMode, worker: u64, workers: u64) -> Self {
        match mode {
            WorkerFlowMode::SharedFlow => Self {
                residue: worker,
                stride: workers,
            },
            WorkerFlowMode::SingleFlow => Self {
                residue: 0,
                stride: 1,
            },
        }
    }

    pub(super) const fn stride(self) -> u64 {
        self.stride
    }

    pub(super) fn at_or_after(self, slot: u64) -> Result<u64, IcmpRealtimeScheduleErrorV1> {
        let remainder = slot % self.stride;
        let distance = if remainder <= self.residue {
            self.residue - remainder
        } else {
            self.stride - (remainder - self.residue)
        };
        slot.checked_add(distance)
            .ok_or(IcmpRealtimeScheduleErrorV1::DeadlineExhausted)
    }
}

impl IcmpRealtimeScheduleV1 {
    /// Two matching preparation failures within sixteen completed slots apply
    /// one bounded increase. Backend or unobserved wake causes cannot enter
    /// this path. Deadlines, guards,
    /// submission windows and recorded misses remain unchanged. The finite
    /// upper bound preserves ingress time even after repeated misses.
    pub(super) fn apply_local_timing(
        &mut self,
        settings: crate::atomic_core::IcmpTimingSettingsV1,
    ) {
        // A preparation-unavailable terminal may reach feedback without ever
        // entering preparation or waiting. Bind this slot's settings before
        // changing the next slot's leads; absent stage timestamps must not
        // cause the projection to invent retrospective settings.
        self.timing_capture.bind_initial_leads([
            self.tuning_settings.preparation_ns(),
            self.tuning_settings.wake_ns(),
        ]);
        self.tuning_settings = settings;
        self.profile.prestage_margin = Duration::from_nanos(settings.preparation_ns());
        self.wake_margin = Duration::from_nanos(settings.wake_ns());
    }
    #[cfg(test)]
    pub(crate) fn new(
        pps: u32,
        worker: usize,
        workers: usize,
        anchor: super::UtcPhaseAnchorV1,
        now: Instant,
    ) -> Result<Self, IcmpRealtimeScheduleErrorV1> {
        let mut schedule = Self::new_for_topology(
            pps,
            worker,
            workers,
            WorkerFlowMode::SingleFlow,
            anchor,
            now,
        )?;
        schedule.service_activated = true;
        Ok(schedule)
    }
}

#[cfg(test)]
std::thread_local! {
    static SLOT_ABANDONMENT_EVIDENCE_FOR_TEST: std::cell::Cell<[u64; 3]> =
        const { std::cell::Cell::new([0; 3]) };
}

#[cfg(test)]
pub(super) fn record_slot_abandonment_for_test(kind: usize) {
    SLOT_ABANDONMENT_EVIDENCE_FOR_TEST.with(|evidence| {
        let mut counts = evidence.get();
        counts[kind] = counts[kind].saturating_add(1);
        evidence.set(counts);
    });
}

#[cfg(test)]
pub(super) fn reset_slot_abandonment_evidence_for_test() {
    SLOT_ABANDONMENT_EVIDENCE_FOR_TEST.with(|evidence| evidence.set([0; 3]));
}

#[cfg(test)]
pub(super) fn slot_abandonment_evidence_for_test() -> [u64; 3] {
    SLOT_ABANDONMENT_EVIDENCE_FOR_TEST.with(std::cell::Cell::get)
}

impl Drop for DueIcmpSlotV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-due-icmp-slot|drop"]
    fn drop(&mut self) {
        if self.schedule.is_some() {
            // An abandoned due slot is a process-fatal ownership break. Drop
            // must not run the normal schedule terminal transaction or return
            // its resource as though a causal terminal permit had existed.
            // Retain the exact claimed schedule until process teardown and
            // publish only fixed abandonment evidence.
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(8));
            #[cfg(test)]
            record_slot_abandonment_for_test(0);
        }
    }
}

impl Drop for IcmpRealtimeScheduleV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-icmp-realtime-schedule|drop"]
    fn drop(&mut self) {
        if self.claimed {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(8));
        }
    }
}

pub(super) fn duration_ns(duration: Duration) -> Result<u64, IcmpRealtimeScheduleErrorV1> {
    u64::try_from(duration.as_nanos()).map_err(|_| IcmpRealtimeScheduleErrorV1::ClockRangeExhausted)
}

pub(super) fn increment(value: &mut u64) -> Result<(), IcmpRealtimeScheduleErrorV1> {
    *value = value
        .checked_add(1)
        .ok_or(IcmpRealtimeScheduleErrorV1::DeadlineExhausted)?;
    Ok(())
}

pub(super) fn validate_runtime_parallelism(
    workers: usize,
    available: usize,
) -> Result<(), IcmpRealtimeScheduleErrorV1> {
    if workers == 0 || available < workers {
        return Err(IcmpRealtimeScheduleErrorV1::InsufficientRuntimeParallelism);
    }
    Ok(())
}

pub(super) const fn current_execution_domain_v1() -> IcmpRealtimeExecutionDomainV1 {
    if cfg!(all(target_os = "linux", target_env = "musl")) {
        IcmpRealtimeExecutionDomainV1::LinuxMusl
    } else if cfg!(target_os = "linux") {
        IcmpRealtimeExecutionDomainV1::LinuxGnu
    } else if cfg!(target_os = "macos") {
        IcmpRealtimeExecutionDomainV1::Macos
    } else if cfg!(target_os = "windows") {
        IcmpRealtimeExecutionDomainV1::WindowsMsvc
    } else if cfg!(target_os = "freebsd") {
        IcmpRealtimeExecutionDomainV1::Freebsd
    } else {
        IcmpRealtimeExecutionDomainV1::Unknown
    }
}
