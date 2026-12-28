//! Socket-bound timing observations. No observation can mint submission authority.
use super::{DescriptorBorrowAuthorizationV1, ManagedSocketDescriptorV1};
use crate::atomic_core::{MonotonicClockV1, SystemMonotonicClockV1};
use crate::worker_support::{
    AuthorizedIcmpSlotV1, EnteredIcmpSlotV1, IcmpRealtimeScheduleErrorV1,
    IcmpSlotAuthorizationFailureV1, IcmpTimingSlotRecordV1, UtcPhaseAnchorV1,
};
use pkthere_runtime_profile::{
    ICMP_ACTIVE_SESSION_UNAVAILABLE_SECONDARY_BIT_V1,
    ICMP_OUTBOUND_REKEY_REQUIRED_SECONDARY_BIT_V1, ICMP_POST_WAIT_DISPATCH_LATE_SECONDARY_BIT_V1,
    ICMP_PRE_REVALIDATION_LATE_SECONDARY_BIT_V1, ICMP_PRE_SERVING_ACQUIRE_LATE_SECONDARY_BIT_V1,
    ICMP_PREPARATION_BLOCKER_SECONDARY_MASK_V1, ICMP_PREPARATION_PROBE_ENTERED_SECONDARY_BIT_V1,
    ICMP_PREPARATION_SNAPSHOT_UNAVAILABLE_SECONDARY_BIT_V1,
    ICMP_PRESTAGE_ELIGIBLE_SECONDARY_BIT_V1, ICMP_REPLY_ID_UNACKED_SECONDARY_BIT_V1,
    ICMP_SERVING_ACQUIRE_LATE_SECONDARY_BIT_V1,
    ICMP_SYNCHRONIZED_RUNWAY_UNAVAILABLE_SECONDARY_BIT_V1,
};
use socket2::Socket;
use std::time::{Duration, Instant};
const ICMP_TIMING_RECORD_STAGE_COUNT_V1: usize = 9;

enum PreparationBlockerV1 {
    SnapshotUnavailable,
    SynchronizedRunwayUnavailable,
    ActiveSessionUnavailable,
    ReplyIdUnacked,
    OutboundRekeyRequired,
}

impl PreparationBlockerV1 {
    const fn secondary_bit(self) -> u16 {
        match self {
            Self::SnapshotUnavailable => ICMP_PREPARATION_SNAPSHOT_UNAVAILABLE_SECONDARY_BIT_V1,
            Self::SynchronizedRunwayUnavailable => {
                ICMP_SYNCHRONIZED_RUNWAY_UNAVAILABLE_SECONDARY_BIT_V1
            }
            Self::ActiveSessionUnavailable => ICMP_ACTIVE_SESSION_UNAVAILABLE_SECONDARY_BIT_V1,
            Self::ReplyIdUnacked => ICMP_REPLY_ID_UNACKED_SECONDARY_BIT_V1,
            Self::OutboundRekeyRequired => ICMP_OUTBOUND_REKEY_REQUIRED_SECONDARY_BIT_V1,
        }
    }
}

/// The worker operation records observations, never supplies clock readings or
/// terminal classifications. This buffer cannot mint submission authority.
#[derive(Default)]
#[must_use = "timing capture must remain bound to its slot until terminal projection"]
pub(crate) struct IcmpTimingCaptureV1 {
    stages: [Option<Instant>; ICMP_TIMING_RECORD_STAGE_COUNT_V1],
    post_wait: [Option<Instant>; 4],
    lead_used: Option<[u64; 2]>,
    central_before: Option<[u64; 2]>,
    secondary: u16,
    #[cfg(all(test, not(miri)))]
    topology_unavailable_rendezvous: Option<TopologyUnavailableRendezvousV1>,
}

#[cfg(all(test, loom, not(miri)))]
type TopologyUnavailableFlagV1 = loom::sync::Arc<loom::sync::atomic::AtomicBool>;
#[cfg(all(test, not(loom), not(miri)))]
type TopologyUnavailableFlagV1 = std::sync::Arc<std::sync::atomic::AtomicBool>;

#[cfg(all(test, not(miri)))]
struct TopologyUnavailableRendezvousV1 {
    observed: TopologyUnavailableFlagV1,
    writer_released: TopologyUnavailableFlagV1,
}

#[cfg(all(test, not(loom), not(miri)))]
mod tests {
    use super::{IcmpTimingCaptureV1, IcmpTimingSlotRecordV1, UtcPhaseAnchorV1};
    use crate::net::managed_socket::wait_until_wake_deadline;
    use pkthere_runtime_profile::{
        ICMP_POST_WAIT_DISPATCH_LATE_SECONDARY_BIT_V1, ICMP_PRE_REVALIDATION_LATE_SECONDARY_BIT_V1,
        ICMP_PRE_SERVING_ACQUIRE_LATE_SECONDARY_BIT_V1, ICMP_SERVING_ACQUIRE_LATE_SECONDARY_BIT_V1,
    };
    use std::net::{Ipv4Addr, UdpSocket};
    use std::time::{Duration, Instant};

    #[test]
    fn wait_capture_keeps_the_actual_absolute_poll_target() {
        let wake = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        wake.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        wake.send_to(b"w", wake.local_addr().unwrap()).unwrap();
        assert_eq!(wake.peek(&mut [0; 1]).unwrap(), 1);
        let requested = Duration::from_millis(2);
        let target = Instant::now() + requested;
        let mut capture = IcmpTimingCaptureV1::default();
        capture.wait_started_until(target, requested);
        assert!(wait_until_wake_deadline(&wake, target).unwrap());
        capture.wait_resumed(requested);
        assert_eq!(capture.stages[2], Some(target));
        assert!(capture.stages[3].is_some_and(|resumed| resumed <= Instant::now()));
    }

    #[test]
    fn central_generation_and_singleton_missed_stages_survive_projection() {
        let now = Instant::now();
        for slot_count in [1, 3] {
            let mut capture = IcmpTimingCaptureV1::default();
            capture.observe_central_adoption([250_000, 62_500], [250_000, 62_500]);
            capture.observed_topology_unavailable();
            capture.stages[0] = Some(now);
            let mut record = IcmpTimingSlotRecordV1 {
                owner: 1,
                slot: 1,
                slot_count,
                slot_stride: 1,
                period_ns: 1_000_000,
                tuning_generation: 2,
                deadline_ns: 1_000_000,
                window_end_ns: 1_250_000,
                terminal_at_ns: 1_300_000,
                stage_timestamps_ns: [0; 9],
                stage_presence: 0,
                post_wait_timestamps_ns: [0; 4],
                post_wait_presence: 0,
                primary: 6,
                secondary: 0,
                receive_overrun_count: 0,
                receive_overrun_stage_ids: [0;
                    pkthere_runtime_profile::ICMP_RECEIVE_OVERRUN_EVENT_CAPACITY_V1],
                receive_overrun_events_ns: [[0; 2];
                    pkthere_runtime_profile::ICMP_RECEIVE_OVERRUN_EVENT_CAPACITY_V1],
                lead_used_ns: [0; 2],
                lead_before_ns: [0; 2],
                lead_after_ns: [250_000, 62_500],
                adaptation_reason: 0,
            };
            capture
                .project_record(&mut record, UtcPhaseAnchorV1::modeled(100, now))
                .unwrap();
            assert_eq!(record.adaptation_reason, 4);
            assert_eq!(record.secondary, 4);
            assert_eq!(record.stage_presence, u16::from(slot_count == 1));
            assert_eq!(
                record.stage_timestamps_ns[0],
                if slot_count == 1 { 100 } else { 0 }
            );
        }
    }

    #[test]
    fn latest_preparation_blocker_replaces_only_the_prior_preparation_blocker() {
        let mut capture = IcmpTimingCaptureV1::default();
        capture.observed_expiry();
        capture.prestage_became_eligible();
        capture.preparation_probe_entered();
        let retained = 1
            | pkthere_runtime_profile::ICMP_PRESTAGE_ELIGIBLE_SECONDARY_BIT_V1
            | pkthere_runtime_profile::ICMP_PREPARATION_PROBE_ENTERED_SECONDARY_BIT_V1;
        capture.observed_preparation_snapshot_unavailable();
        assert_eq!(
            capture.secondary,
            retained
                | pkthere_runtime_profile::ICMP_PREPARATION_SNAPSHOT_UNAVAILABLE_SECONDARY_BIT_V1
        );
        capture.observed_synchronized_runway_unavailable();
        assert_eq!(
            capture.secondary,
            retained
                | pkthere_runtime_profile::ICMP_SYNCHRONIZED_RUNWAY_UNAVAILABLE_SECONDARY_BIT_V1
        );
        capture.observed_active_session_unavailable();
        assert_eq!(
            capture.secondary,
            retained | pkthere_runtime_profile::ICMP_ACTIVE_SESSION_UNAVAILABLE_SECONDARY_BIT_V1
        );
        capture.observed_reply_id_unacked();
        assert_eq!(
            capture.secondary,
            retained | pkthere_runtime_profile::ICMP_REPLY_ID_UNACKED_SECONDARY_BIT_V1
        );
        capture.observed_outbound_rekey_required();
        assert_eq!(
            capture.secondary,
            retained | pkthere_runtime_profile::ICMP_OUTBOUND_REKEY_REQUIRED_SECONDARY_BIT_V1
        );
        capture.preparation_preconditions_satisfied();
        assert_eq!(capture.secondary, retained);
    }

    #[test]
    fn post_wait_projection_identifies_the_first_actual_late_boundary() {
        let base = Instant::now();
        let anchor = UtcPhaseAnchorV1::modeled(1_000_000, base);
        for (offsets, expected) in [
            (
                [
                    Duration::from_nanos(1_251),
                    Duration::from_nanos(1_252),
                    Duration::from_nanos(1_253),
                    Duration::from_nanos(1_254),
                ],
                ICMP_POST_WAIT_DISPATCH_LATE_SECONDARY_BIT_V1,
            ),
            (
                [
                    Duration::from_nanos(1_100),
                    Duration::from_nanos(1_251),
                    Duration::from_nanos(1_252),
                    Duration::from_nanos(1_253),
                ],
                ICMP_PRE_SERVING_ACQUIRE_LATE_SECONDARY_BIT_V1,
            ),
            (
                [
                    Duration::from_nanos(1_100),
                    Duration::from_nanos(1_200),
                    Duration::from_nanos(1_251),
                    Duration::from_nanos(1_252),
                ],
                ICMP_SERVING_ACQUIRE_LATE_SECONDARY_BIT_V1,
            ),
            (
                [
                    Duration::from_nanos(1_100),
                    Duration::from_nanos(1_150),
                    Duration::from_nanos(1_200),
                    Duration::from_nanos(1_251),
                ],
                ICMP_PRE_REVALIDATION_LATE_SECONDARY_BIT_V1,
            ),
        ] {
            let mut capture = IcmpTimingCaptureV1::default();
            capture.stages[3] = Some(base + Duration::from_nanos(1_000));
            capture.post_wait = offsets.map(|offset| Some(base + offset));
            let mut record = IcmpTimingSlotRecordV1 {
                owner: 0,
                slot: 1,
                slot_count: 1,
                slot_stride: 1,
                period_ns: 1_000_000,
                tuning_generation: 1,
                deadline_ns: 1_001_000,
                window_end_ns: 1_001_250,
                terminal_at_ns: 1_001_300,
                stage_timestamps_ns: [0; 9],
                stage_presence: 0,
                post_wait_timestamps_ns: [0; 4],
                post_wait_presence: 0,
                primary: 3,
                secondary: 0,
                receive_overrun_count: 0,
                receive_overrun_stage_ids: [0;
                    pkthere_runtime_profile::ICMP_RECEIVE_OVERRUN_EVENT_CAPACITY_V1],
                receive_overrun_events_ns: [[0; 2];
                    pkthere_runtime_profile::ICMP_RECEIVE_OVERRUN_EVENT_CAPACITY_V1],
                lead_used_ns: [0; 2],
                lead_before_ns: [0; 2],
                lead_after_ns: [250_000, 62_500],
                adaptation_reason: 0,
            };
            capture.project_record(&mut record, anchor).unwrap();
            assert_eq!(record.post_wait_presence, 15);
            assert_eq!(record.secondary, expected);
            assert_eq!(
                record.primary, 3,
                "secondary causation cannot relabel a slot"
            );
        }
    }
}

impl IcmpTimingCaptureV1 {
    pub(crate) fn preparation_was_attempted(&self) -> bool {
        self.stages[0].is_some() || self.stages[1].is_some()
    }

    pub(crate) fn preparation_was_late(&self, guard_start: Instant) -> bool {
        self.stages[1].is_some_and(|completed| completed >= guard_start)
    }

    pub(crate) fn observed_expiry(&mut self) {
        self.secondary |= 1;
    }
    pub(crate) fn observed_identity_invalidation(&mut self) {
        self.secondary |= 2;
    }
    pub(crate) fn observed_topology_unavailable(&mut self) {
        self.secondary |= 4;
        #[cfg(all(test, not(miri)))]
        if let Some(rendezvous) = self.topology_unavailable_rendezvous.take() {
            rendezvous
                .observed
                .store(true, std::sync::atomic::Ordering::Release);
            while !rendezvous
                .writer_released
                .load(std::sync::atomic::Ordering::Acquire)
            {
                #[cfg(loom)]
                loom::thread::yield_now();
                #[cfg(not(loom))]
                std::thread::yield_now();
            }
        }
    }

    #[cfg(all(test, not(miri)))]
    pub(crate) fn bind_topology_unavailable_rendezvous_for_test(
        &mut self,
        observed: TopologyUnavailableFlagV1,
        writer_released: TopologyUnavailableFlagV1,
    ) {
        assert!(
            self.topology_unavailable_rendezvous
                .replace(TopologyUnavailableRendezvousV1 {
                    observed,
                    writer_released,
                })
                .is_none(),
            "topology-unavailable schedule rendezvous bound twice"
        );
    }
    pub(crate) fn observed_descriptor_unavailable(&mut self) {
        self.secondary |= 8;
    }
    fn observed_preparation_blocker(&mut self, blocker: PreparationBlockerV1) {
        let blocker = blocker.secondary_bit();
        self.secondary = self.secondary & !ICMP_PREPARATION_BLOCKER_SECONDARY_MASK_V1 | blocker;
    }
    pub(crate) fn observed_preparation_snapshot_unavailable(&mut self) {
        self.observed_preparation_blocker(PreparationBlockerV1::SnapshotUnavailable);
    }
    pub(crate) fn observed_synchronized_runway_unavailable(&mut self) {
        self.observed_preparation_blocker(PreparationBlockerV1::SynchronizedRunwayUnavailable);
    }
    pub(crate) fn observed_active_session_unavailable(&mut self) {
        self.observed_preparation_blocker(PreparationBlockerV1::ActiveSessionUnavailable);
    }
    pub(crate) fn observed_reply_id_unacked(&mut self) {
        self.observed_preparation_blocker(PreparationBlockerV1::ReplyIdUnacked);
    }
    pub(crate) fn observed_outbound_rekey_required(&mut self) {
        self.observed_preparation_blocker(PreparationBlockerV1::OutboundRekeyRequired);
    }
    pub(crate) fn preparation_preconditions_satisfied(&mut self) {
        self.secondary &= !ICMP_PREPARATION_BLOCKER_SECONDARY_MASK_V1;
    }
    pub(crate) fn prestage_became_eligible(&mut self) {
        self.secondary |= ICMP_PRESTAGE_ELIGIBLE_SECONDARY_BIT_V1;
    }
    pub(crate) fn preparation_probe_entered(&mut self) {
        self.secondary |= ICMP_PREPARATION_PROBE_ENTERED_SECONDARY_BIT_V1;
    }
    #[cfg(test)]
    pub(crate) fn preparation_path_for_test(&self) -> (bool, bool) {
        (
            self.secondary & ICMP_PRESTAGE_ELIGIBLE_SECONDARY_BIT_V1 != 0,
            self.secondary & ICMP_PREPARATION_PROBE_ENTERED_SECONDARY_BIT_V1 != 0,
        )
    }
    fn observe(
        &mut self,
        stage: usize,
        clock: &impl MonotonicClockV1<Instant = Instant, Duration = Duration>,
    ) {
        self.stages[stage] = Some(clock.sample());
    }
    pub(crate) fn wait_started(&mut self, wait: Duration) {
        if let Some(target) = Instant::now().checked_add(wait) {
            self.wait_started_until(target, wait);
        }
    }

    /// `target` is the actual wait's scheduling input, not a caller-supplied
    /// clock observation. Preserve it exactly instead of resampling a later
    /// now and extending that target. Actual resumption is sampled below.
    pub(crate) fn wait_started_until(&mut self, target: Instant, requested: Duration) {
        if !requested.is_zero() {
            self.stages[2] = Some(target);
            self.stages[3] = None;
            self.post_wait = [None; 4];
        }
    }

    pub(crate) fn wait_resumed(&mut self, wait: Duration) {
        if !wait.is_zero() && self.stages[2].is_some() {
            self.stages[3] = Some(Instant::now());
        }
    }

    pub(crate) fn post_wait_dispatch_entered(&mut self) {
        if self.stages[3].is_some() {
            self.post_wait = [Some(Instant::now()), None, None, None];
        }
    }

    pub(crate) fn serving_acquisition_started(&mut self) {
        if self.post_wait[0].is_some() && self.post_wait[1].is_none() {
            self.post_wait[1] = Some(Instant::now());
        }
    }

    pub(crate) fn serving_acquisition_completed(&mut self) {
        if self.post_wait[1].is_some() && self.post_wait[2].is_none() {
            self.post_wait[2] = Some(Instant::now());
        }
    }

    pub(crate) fn slot_service_entered(&mut self) {
        if self.post_wait[2].is_some() && self.post_wait[3].is_none() {
            self.post_wait[3] = Some(Instant::now());
        }
    }

    #[cfg(test)]
    pub(crate) fn post_wait_state_for_test(&self) -> (bool, u8) {
        (
            self.stages[3].is_some(),
            self.post_wait
                .iter()
                .enumerate()
                .fold(0, |presence, (index, value)| {
                    presence | (u8::from(value.is_some()) << index)
                }),
        )
    }

    pub(crate) fn wake_was_late(&self, window_end: Instant) -> bool {
        self.stages[2].is_some() && self.stages[3].is_some_and(|at| at > window_end)
    }

    pub(crate) fn observed_wake_slack(&self, deadline: Instant) -> Option<u64> {
        self.stages[3]
            .and_then(|at| deadline.checked_duration_since(at))
            .and_then(|slack| u64::try_from(slack.as_nanos()).ok())
    }

    pub(crate) fn preparation_started(&mut self) {
        self.observe(0, &SystemMonotonicClockV1);
    }

    pub(crate) fn preparation_completed(&mut self, now: Instant) {
        self.stages[1] = Some(now);
    }

    pub(crate) fn revalidation_started(&mut self) {
        self.observe(4, &SystemMonotonicClockV1);
    }

    pub(crate) fn revalidation_completed(&mut self) {
        self.observe(5, &SystemMonotonicClockV1);
    }

    pub(crate) fn syscall_boundary(&mut self, now: Instant) {
        self.stages[8] = Some(now);
    }

    pub(crate) fn revalidation_was_late(&self, window_end: Instant) -> bool {
        self.stages[5].is_some_and(|at| at > window_end)
    }

    pub(crate) fn descriptor_acquisition_was_late(&self, window_end: Instant) -> bool {
        self.stages[7].is_some_and(|at| at > window_end)
    }
}

#[must_use = "actual descriptor acquisition must project into its exact slot observation"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct DescriptorAcquisitionEvidenceV1 {
    started: Instant,
    completed: Instant,
}
impl DescriptorAcquisitionEvidenceV1 {
    pub(crate) fn project_into(self, capture: &mut IcmpTimingCaptureV1) {
        capture.stages[6] = Some(self.started);
        capture.stages[7] = Some(self.completed);
    }
}
impl ManagedSocketDescriptorV1 {
    pub(super) fn borrow_realtime<'permit, 'schedule>(
        &'permit self,
        authorization: &'permit impl DescriptorBorrowAuthorizationV1,
        slot: AuthorizedIcmpSlotV1<'schedule>,
    ) -> Result<(&'permit Socket, EnteredIcmpSlotV1<'schedule>), IcmpSlotAuthorizationFailureV1>
    {
        let started = Instant::now();
        let descriptor = self.borrow(authorization).unwrap_or_else(|| {
            crate::runtime_support::fatal_invariant_or_shutdown_static(
                "authorized realtime send lost its prevalidated descriptor",
            )
        });
        let completed = Instant::now();
        let entered = slot.enter_backend_after_descriptor(DescriptorAcquisitionEvidenceV1 {
            started,
            completed,
        })?;
        #[cfg(test)]
        entered.assert_actual_descriptor_observed_for_test();
        Ok((descriptor, entered))
    }
}
impl IcmpTimingCaptureV1 {
    #[cfg(test)]
    pub(crate) fn assert_descriptor_observed_for_test(&self, boundary: Instant) {
        let started = self.stages[6].expect("actual descriptor start must be observed");
        let completed = self.stages[7].expect("actual descriptor completion must be observed");
        assert!(
            started <= completed && completed <= boundary,
            "descriptor acquisition must precede the exact userspace boundary"
        );
    }
    pub(crate) fn bind_initial_leads(&mut self, leads: [u64; 2]) {
        self.lead_used.get_or_insert(leads);
    }
    pub(crate) fn observe_central_adoption(&mut self, before: [u64; 2], after: [u64; 2]) {
        self.central_before = Some(before);
        self.lead_used = Some(after);
    }
    pub(crate) fn project_record(
        self,
        record: &mut IcmpTimingSlotRecordV1,
        anchor: UtcPhaseAnchorV1,
    ) -> Result<(), IcmpRealtimeScheduleErrorV1> {
        let after = record.lead_after_ns;
        record.lead_used_ns = self.lead_used.unwrap_or(after);
        record.lead_before_ns = self.central_before.unwrap_or(record.lead_used_ns);
        record.adaptation_reason = if self.central_before.is_some() {
            4
        } else if record.lead_before_ns == after {
            0
        } else {
            match record.primary {
                1 => 1,
                2 => 2,
                _ => 3,
            }
        };
        record.secondary |= self.secondary;
        if record.slot_count == 1 {
            for (stage, timestamp) in self.stages.into_iter().enumerate() {
                if let Some(timestamp) = timestamp {
                    record.stage_timestamps_ns[stage] = anchor.utc_at(timestamp)?;
                    record.stage_presence |= 1 << stage;
                }
            }
            for (stage, timestamp) in self.post_wait.into_iter().enumerate() {
                if let Some(timestamp) = timestamp {
                    record.post_wait_timestamps_ns[stage] = anchor.utc_at(timestamp)?;
                    record.post_wait_presence |= 1 << stage;
                }
            }
            let window_end = record.window_end_ns;
            let [
                dispatch,
                acquisition_start,
                acquisition_end,
                service_entered,
            ] = record.post_wait_timestamps_ns;
            if record.post_wait_presence & 1 != 0 && dispatch > window_end {
                record.secondary |= ICMP_POST_WAIT_DISPATCH_LATE_SECONDARY_BIT_V1;
            } else if record.post_wait_presence & 2 != 0 && acquisition_start > window_end {
                record.secondary |= ICMP_PRE_SERVING_ACQUIRE_LATE_SECONDARY_BIT_V1;
            } else if record.post_wait_presence & 4 != 0 && acquisition_end > window_end {
                record.secondary |= ICMP_SERVING_ACQUIRE_LATE_SECONDARY_BIT_V1;
            } else if record.post_wait_presence & 8 != 0 && service_entered > window_end {
                record.secondary |= ICMP_PRE_REVALIDATION_LATE_SECONDARY_BIT_V1;
            }
        }
        Ok(())
    }
    #[cfg(test)]
    pub(crate) fn observe_for_test(
        &mut self,
        stage: usize,
        clock: &impl MonotonicClockV1<Instant = Instant, Duration = Duration>,
    ) {
        self.observe(stage, clock);
    }
}
