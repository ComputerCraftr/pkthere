//! Authority-free one-way slot observations for the preallocated evidence lane.
use super::finality::{duration_ns, increment};
use super::{IcmpRealtimeScheduleErrorV1, IcmpRealtimeScheduleV1, IcmpRealtimeTransmitDirectionV1};
use crate::atomic_core::MonotonicClockV1;
use crate::authority::record_icmp_realtime_evidence;
use crate::deferred_observability::DiagnosticDirectionV1;
use crate::deferred_observability::DiagnosticLevelV1::Debug;
use crate::deferred_observability::DiagnosticPublishResultV1;
use crate::deferred_observability::DiagnosticReasonV1::SyncMissedRange;
use crate::deferred_observability::publish_icmp_realtime_summary;
use crate::deferred_observability::publish_worker_reason;
use crate::deferred_observability::{TimingEvidencePublishV1, publish_icmp_timing_record};
use crate::net::managed_socket::IcmpTimingCaptureV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use pkthere_runtime_profile::{
    ICMP_RECEIVE_OVERRUN_EVENT_CAPACITY_V1, ICMP_RECEIVE_OVERRUN_SECONDARY_BIT_V1,
    IcmpTimingOverrunStageV1,
};
use std::time::{Duration, Instant};

/// Numeric representation belongs only to emitted observations. Protocol code
/// obtains primary outcomes through its sealed operation stages, not this type.
pub(crate) const ICMP_TIMING_RECORD_STAGE_COUNT_V1: usize = 9;

#[derive(Default)]
pub(super) struct ReceiveOverrunCaptureV1 {
    count: u64,
    events: [Option<(IcmpTimingOverrunStageV1, Instant, Instant)>;
        ICMP_RECEIVE_OVERRUN_EVENT_CAPACITY_V1],
}

impl IcmpRealtimeScheduleV1 {
    pub(super) fn admit_received_packet_parse_with_clock(
        &mut self,
        clock: &impl MonotonicClockV1<Instant = Instant, Duration = Duration>,
    ) -> Result<bool, IcmpRealtimeScheduleErrorV1> {
        self.admit_received_packet_stage_with_clock(IcmpTimingOverrunStageV1::Parse, clock)
    }

    pub(super) fn admit_received_packet_stage_with_clock(
        &mut self,
        observation_stage: IcmpTimingOverrunStageV1,
        clock: &impl MonotonicClockV1<Instant = Instant, Duration = Duration>,
    ) -> Result<bool, IcmpRealtimeScheduleErrorV1> {
        let stage = match observation_stage {
            IcmpTimingOverrunStageV1::Parse => super::IcmpPacketStageV1::Parse,
            IcmpTimingOverrunStageV1::Admission => super::IcmpPacketStageV1::Admission,
            IcmpTimingOverrunStageV1::Dispatch => super::IcmpPacketStageV1::Dispatch,
        };
        let observed = clock.sample();
        if self.permits_packet_stage(stage, observed)? {
            return Ok(true);
        }
        let deadline = self
            .anchor
            .monotonic_at(self.timeline.deadline(self.timeline.next_index())?)?;
        let cutoff = deadline
            .checked_sub(self.profile.slot_guard + self.profile.stage_bound(stage))
            .ok_or(IcmpRealtimeScheduleErrorV1::DeadlineExhausted)?;
        let index = usize::try_from(self.receive_overruns.count)
            .map_err(|_| IcmpRealtimeScheduleErrorV1::DeadlineExhausted)?;
        if let Some(event) = self.receive_overruns.events.get_mut(index) {
            *event = Some((observation_stage, observed, cutoff));
        } else {
            increment(&mut self.evidence.timing_evidence_overflow)?;
        }
        increment(&mut self.receive_overruns.count)?;
        increment(&mut self.evidence.busy_stage_misses)?;
        self.incomplete = true;
        Ok(false)
    }
    /// One-way diagnostics at the consuming schedule terminal. Retention
    /// observations cannot affect slot disposition, ownership or timing.
    pub(in crate::net::packet_transaction) fn finish_timing_summary(
        mut self,
        retention_observations: (u64, u64),
    ) {
        if self.claimed || self.retained_preparation.is_some() {
            fatal_invariant_or_shutdown_static(
                "timing summary attempted before exact slot finality",
            );
        }
        self.evidence.payload_replacements = retention_observations.0;
        self.evidence.payload_expirations = retention_observations.1;
        let direction = match self.owner.direction {
            IcmpRealtimeTransmitDirectionV1::ClientToUpstream => {
                DiagnosticDirectionV1::ClientToUpstream
            }
        };
        let worker = usize::try_from(self.owner.worker_pair).unwrap_or_else(|_| {
            fatal_invariant_or_shutdown_static("timing summary owner is not representable")
        });
        match publish_icmp_realtime_summary(worker, direction, self.evidence) {
            DiagnosticPublishResultV1::Published => {}
            DiagnosticPublishResultV1::Suppressed
            | DiagnosticPublishResultV1::DroppedFull
            | DiagnosticPublishResultV1::Degraded => {
                self.evidence.timing_evidence_overflow =
                    self.evidence.timing_evidence_overflow.saturating_add(1);
            }
        }
        record_icmp_realtime_evidence(self.evidence);
    }

    pub(crate) fn acknowledge_missed_slot(
        &mut self,
        slot: u64,
        now: Instant,
    ) -> Result<(), IcmpRealtimeScheduleErrorV1> {
        if self.claimed || slot != self.timeline.next_index() {
            return Err(IcmpRealtimeScheduleErrorV1::SlotIdentityMismatch);
        }
        let now_utc = self.anchor.utc_at(now)?;
        if now_utc <= self.window_end_utc(slot)? {
            return Err(IcmpRealtimeScheduleErrorV1::SlotIdentityMismatch);
        }
        // Skip arithmetically, but terminalize *every* owned assignment in the
        // range. Shared workers count their residue/stride, not other workers'
        // slots. No catch-up send or per-skipped-slot loop is permitted.
        let mut next = self.timeline;
        // Reaching a deadline is not the same as missing its immutable
        // submission window. Keep the latest assignment if its window is
        // still open; its own preparation/backend terminal must classify it.
        let last_closed_deadline = now_utc
            .checked_sub(duration_ns(self.profile.submission_jitter)?)
            .and_then(|cutoff| cutoff.checked_sub(1))
            .ok_or(IcmpRealtimeScheduleErrorV1::DeadlineExhausted)?;
        let next_slot = self
            .assignment
            .at_or_after(next.skip_past(last_closed_deadline)?)?;
        next.seek_to(next_slot)?;
        let count = next_slot
            .checked_sub(slot)
            .and_then(|distance| distance.checked_div(self.assignment.stride()))
            .filter(|count| *count != 0)
            .ok_or(IcmpRealtimeScheduleErrorV1::SlotIdentityMismatch)?;
        let assigned = self
            .evidence
            .assigned_slots
            .checked_add(count)
            .ok_or(IcmpRealtimeScheduleErrorV1::DeadlineExhausted)?;
        let window_end = self.anchor.monotonic_at(self.window_end_utc(slot)?)?;
        let deadline = self.anchor.monotonic_at(self.timeline.deadline(slot)?)?;
        let guard_start = deadline
            .checked_sub(self.profile.slot_guard)
            .ok_or(IcmpRealtimeScheduleErrorV1::DeadlineExhausted)?;
        let entered_stage = if self.timing_capture.preparation_was_late(guard_start) {
            // A completed preparation outside its guard is the first cause,
            // even when later revalidation also crosses the submission window.
            Some((&mut self.evidence.preparation_misses, 1))
        } else if self.timing_capture.wake_was_late(window_end) {
            Some((&mut self.evidence.wake_late, 2))
        } else if self.timing_capture.revalidation_was_late(window_end) {
            Some((&mut self.evidence.revalidation_late, 3))
        } else if self
            .timing_capture
            .descriptor_acquisition_was_late(window_end)
        {
            Some((&mut self.evidence.descriptor_acquire_late, 4))
        } else {
            None
        };
        let first_primary = if let Some((counter, primary)) = entered_stage {
            *counter = counter
                .checked_add(1)
                .ok_or(IcmpRealtimeScheduleErrorV1::DeadlineExhausted)?;
            primary
        } else {
            6
        };
        let skipped_count = count - u64::from(first_primary != 6);
        let missed = self
            .evidence
            .missed_before_service
            .checked_add(skipped_count)
            .ok_or(IcmpRealtimeScheduleErrorV1::DeadlineExhausted)?;
        let lateness = now
            .checked_duration_since(deadline)
            .ok_or(IcmpRealtimeScheduleErrorV1::SlotIdentityMismatch)?;
        let lateness_ns = duration_ns(lateness)?;
        self.incomplete = true;
        self.evidence.assigned_slots = assigned;
        self.evidence.missed_before_service = missed;
        self.evidence.maximum_lateness_ns = self.evidence.maximum_lateness_ns.max(lateness_ns);
        if first_primary == 1 {
            if let Some(settings) = self.timing_feedback.preparation_unavailable() {
                self.apply_local_timing(settings);
            }
        } else if first_primary == 2 {
            if let Some(settings) = self.timing_feedback.wake_late() {
                self.apply_local_timing(settings);
            }
        } else if first_primary != 6 {
            self.timing_feedback.untunable_failure();
        }
        self.publish_timing_terminal(slot, 1, first_primary, now)?;
        // Only the first assignment may have entered preparation or a wait.
        // Later skipped assignments have no invented stage observations.
        if count > 1 {
            let first_skipped = slot
                .checked_add(self.assignment.stride())
                .ok_or(IcmpRealtimeScheduleErrorV1::DeadlineExhausted)?;
            self.publish_timing_terminal(first_skipped, count - 1, 6, now)?;
        }
        self.timeline = next;
        // The exact assignment has terminalized, including when the backend
        // discovers a missed window after retained preparation. Its completion
        // returns idle custody; the old marker must not poison the next
        // boundary's coherent tuning adoption.
        self.retained_preparation = None;
        self.timing_feedback.skipped_slots(skipped_count);
        // A fixed-size range expands to first + n*stride, 0 <= n < count.
        // This is a one-way observational projection, never protocol input.
        publish_worker_reason(
            Debug,
            SyncMissedRange,
            [slot, count, self.assignment.stride(), lateness_ns],
        )
        .discard_observational();
        Ok(())
    }
}

/// Stage timestamps share the schedule's fixed monotonic-to-UTC epoch mapping.
/// An unset presence bit means the stage was never reached, not timestamp zero.
#[derive(Clone, Copy, Debug)]
#[must_use = "timing records must be published to the bounded evidence lane"]
pub(crate) struct IcmpTimingSlotRecordV1 {
    pub(crate) owner: u64,
    pub(crate) slot: u64,
    pub(crate) slot_count: u64,
    pub(crate) slot_stride: u64,
    pub(crate) period_ns: u64,
    pub(crate) tuning_generation: u64,
    pub(crate) deadline_ns: u64,
    pub(crate) window_end_ns: u64,
    pub(crate) terminal_at_ns: u64,
    pub(crate) stage_timestamps_ns: [u64; 9],
    pub(crate) stage_presence: u16,
    pub(crate) post_wait_timestamps_ns: [u64; 4],
    pub(crate) post_wait_presence: u8,
    pub(crate) primary: u8,
    pub(crate) secondary: u16,
    pub(crate) receive_overrun_count: u64,
    pub(crate) receive_overrun_events_ns: [[u64; 2]; ICMP_RECEIVE_OVERRUN_EVENT_CAPACITY_V1],
    pub(crate) receive_overrun_stage_ids: [u8; ICMP_RECEIVE_OVERRUN_EVENT_CAPACITY_V1],
    pub(crate) lead_used_ns: [u64; 2],
    pub(crate) lead_before_ns: [u64; 2],
    pub(crate) lead_after_ns: [u64; 2],
    pub(crate) adaptation_reason: u8,
}

#[cfg(all(test, not(loom), not(miri)))]
mod tests {
    use super::IcmpRealtimeScheduleV1;
    use crate::allocation_test_support::count_allocations;
    use crate::atomic_core::MonotonicClockV1;
    use crate::atomic_core::{IcmpTimingWriterCoreV1, PublishedIcmpTimingV1};
    use crate::cli::WorkerFlowMode;
    use crate::deferred_observability::{
        DiagnosticCodeV1, DiagnosticRuntimeV1, install_worker_diagnostics_v1,
    };
    use crate::net::managed_socket::wait_until_wake;
    use crate::net::packet_transaction::pacing::{
        IcmpSlotAuthorizationFailureV1, IcmpSlotPollV1, UtcPhaseAnchorV1,
    };
    use pkthere_runtime_profile::CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
    use pkthere_runtime_profile::SYNC_SUBMISSION_WINDOW_V1;
    use std::net::UdpSocket;
    use std::sync::atomic::AtomicU64;
    use std::time::{Duration, Instant};

    #[test]
    #[doc = "pkthere-evidence|consuming-runtime-timing-summary|ICMP-TIMING-CERTIFICATION-001|production-core|native|net::packet_transaction::pacing::timing_record::tests::consuming_schedule_terminal_publishes_exact_runtime_summary"]
    #[doc = "pkthere-allocation-supplement|runtime-timing-summary-terminal-v1"]
    fn consuming_schedule_terminal_publishes_exact_runtime_summary() {
        let mut runtime = DiagnosticRuntimeV1::bootstrap(1).unwrap();
        let mut consumer = runtime.take_consumer().unwrap();
        let installed = install_worker_diagnostics_v1(runtime.take_worker(0).unwrap()).unwrap();
        let now = Instant::now();
        let rate = CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
        let period = Duration::from_nanos(1_000_000_000 / u64::from(rate));
        let schedule =
            IcmpRealtimeScheduleV1::new(rate, 0, 1, UtcPhaseAnchorV1::modeled(0, now), now)
                .unwrap();
        let mut returned = None;
        let _terminal = schedule
            .claim_due_owned(now + period, &mut returned)
            .unwrap()
            .complete_backend_preparation_rejected()
            .unwrap();
        let schedule = returned.unwrap();
        let observed = schedule.audit_evidence();
        let ((), allocations) = count_allocations(|| schedule.finish_timing_summary((0, 0)));
        assert_eq!(allocations, 0, "normal schedule terminal must not allocate");
        installed.finish().unwrap().seal();
        let summaries = consumer
            .drain_record_values_for_test()
            .into_iter()
            .filter(|record| record.code == DiagnosticCodeV1::IcmpRealtimeEvidence)
            .collect::<Vec<_>>();
        assert_eq!(summaries.len(), 1, "one consuming terminal, one summary");
        let summary = &summaries[0];
        assert_eq!(summary.values[0], observed.assigned_slots);
        assert_eq!(summary.values[2], observed.preparation_misses);
        assert_eq!(
            summary.values[12],
            SYNC_SUBMISSION_WINDOW_V1.as_nanos() as u64
        );
        assert_eq!(
            summary.values[28], 0,
            "the installed evidence lane was complete"
        );
        let slots = consumer.drain_timing_records_for_test();
        assert_eq!(slots.len(), 1);
        assert_eq!(slots[0].slot_count, observed.assigned_slots);
        assert_eq!(slots[0].primary, 1);
        assert_eq!(
            slots[0].window_end_ns - slots[0].deadline_ns,
            summary.values[12]
        );
        runtime.take_stats_output().unwrap().terminal_release();
        runtime.take_supervisor().unwrap().finish();
        runtime.seal_unclaimed().unwrap();
        consumer.finish_for_test();
    }

    #[test]
    fn submission_window_is_identical_to_summary_at_every_supported_cadence() {
        let now = Instant::now();
        for rate in 1..=CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1 {
            let schedule =
                IcmpRealtimeScheduleV1::new(rate, 0, 1, UtcPhaseAnchorV1::modeled(0, now), now)
                    .unwrap();
            let slot = schedule.timeline.next_index();
            let width =
                schedule.window_end_utc(slot).unwrap() - schedule.timeline.deadline(slot).unwrap();
            assert_eq!(width, SYNC_SUBMISSION_WINDOW_V1.as_nanos() as u64);
            assert_eq!(width, schedule.audit_evidence().submission_jitter_ns);
        }
    }

    #[test]
    #[doc = "pkthere-allocation-supplement|idle-wait-missed-assignment-v1"]
    fn actual_idle_wait_resumption_survives_a_missed_unprepared_assignment() {
        let mut runtime = DiagnosticRuntimeV1::bootstrap(1).unwrap();
        let mut consumer = runtime.take_consumer().unwrap();
        let installed = install_worker_diagnostics_v1(runtime.take_worker(0).unwrap()).unwrap();
        let wake = UdpSocket::bind("127.0.0.1:0").unwrap();
        wake.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        wake.send_to(b"wake", wake.local_addr().unwrap()).unwrap();
        assert_eq!(wake.peek(&mut [0; 4]).unwrap(), 4);
        let rate = CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
        let period = Duration::from_nanos(1_000_000_000 / u64::from(rate));
        let origin = Instant::now() - period * 2;
        let mut schedule =
            IcmpRealtimeScheduleV1::new(rate, 0, 1, UtcPhaseAnchorV1::modeled(0, origin), origin)
                .unwrap();
        let ((), allocations) = count_allocations(|| {
            schedule.timing_capture().wait_started(period);
            assert!(wait_until_wake(&wake, period).unwrap());
            schedule.timing_capture().wait_resumed(period);
            let now = Instant::now();
            let IcmpSlotPollV1::Missed { slot } = schedule.poll(now).unwrap() else {
                panic!("the actual resumed idle owner is beyond its fixed window");
            };
            schedule.acknowledge_missed_slot(slot, now).unwrap();
        });
        assert_eq!(allocations, 0);
        let audit = schedule.audit_evidence();
        assert_eq!(audit.wake_late, 1);
        assert_eq!(audit.preparation_misses, 0);
        let records = consumer.drain_timing_records_for_test();
        assert_eq!(records[0].primary, 2);
        assert_eq!(
            records[0].stage_presence, 12,
            "no preparation was fabricated"
        );
        assert!(records[0].stage_timestamps_ns[3] > records[0].window_end_ns);
        assert_eq!(
            records.iter().map(|record| record.slot_count).sum::<u64>(),
            audit.assigned_slots
        );
        assert!(records[1..].iter().all(|record| record.stage_presence == 0));
        schedule.finish_timing_summary((0, 0));
        installed.finish().unwrap().seal();
        runtime.take_stats_output().unwrap().terminal_release();
        runtime.take_supervisor().unwrap().finish();
        runtime.seal_unclaimed().unwrap();
        consumer.finish_for_test();
    }

    #[test]
    #[doc = "pkthere-evidence|unprepared-slot-tuning-continuity|ICMP-TIMING-CERTIFICATION-001|production-core|native|net::packet_transaction::pacing::timing_record::tests::unprepared_failure_records_old_settings_before_local_adaptation"]
    fn unprepared_failure_records_old_settings_before_local_adaptation() {
        let mut runtime = DiagnosticRuntimeV1::bootstrap(1).unwrap();
        let mut consumer = runtime.take_consumer().unwrap();
        let installed = install_worker_diagnostics_v1(runtime.take_worker(0).unwrap()).unwrap();
        let now = Instant::now();
        let rate = CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
        let period = Duration::from_nanos(1_000_000_000 / u64::from(rate));
        let mut schedule =
            IcmpRealtimeScheduleV1::new(rate, 0, 1, UtcPhaseAnchorV1::modeled(0, now), now)
                .unwrap();
        let initial = [
            schedule.tuning_settings.preparation_ns(),
            schedule.tuning_settings.wake_ns(),
        ];
        for slot in 1..=3 {
            // This fixture represents a preparation that actually started but
            // failed to produce a retained send, not an unserviced guard.
            schedule.timing_capture.preparation_started();
            let mut returned = None;
            let _terminal = schedule
                .claim_due_owned(now + period * slot, &mut returned)
                .unwrap()
                .complete_backend_preparation_rejected()
                .unwrap();
            schedule = returned.unwrap();
        }
        schedule.finish_timing_summary((0, 0));
        installed.finish().unwrap().seal();
        let rows = consumer.drain_timing_records_for_test();
        assert_eq!(rows.len(), 3);
        assert!(
            rows.iter()
                .all(|row| row.primary == 1 && row.stage_presence == 1)
        );
        assert_eq!(rows[0].lead_after_ns, initial);
        assert_eq!(rows[1].lead_used_ns, initial);
        assert_eq!(rows[1].lead_before_ns, initial);
        assert_eq!(rows[1].adaptation_reason, 1);
        assert!(rows[1].lead_after_ns[0] > initial[0]);
        assert_eq!(rows[1].lead_after_ns[1], initial[1]);
        assert_eq!(rows[2].lead_used_ns, rows[1].lead_after_ns);
        assert_eq!(rows[2].adaptation_reason, 0);
        runtime.take_stats_output().unwrap().terminal_release();
        runtime.take_supervisor().unwrap().finish();
        runtime.seal_unclaimed().unwrap();
        consumer.finish_for_test();
    }

    struct ControlledClock(Instant);
    impl MonotonicClockV1 for ControlledClock {
        type Instant = Instant;
        type Duration = Duration;
        fn sample(&self) -> Instant {
            self.0
        }
        fn checked_add(&self, at: Instant, duration: Duration) -> Option<Instant> {
            at.checked_add(duration)
        }
    }

    #[test]
    #[doc = "pkthere-evidence|preparation-rejection-terminal-clock|ICMP-TIMING-CERTIFICATION-001|production-core|native|net::packet_transaction::pacing::timing_record::tests::late_preparation_terminal_samples_after_reached_revalidation"]
    fn late_preparation_terminal_samples_after_reached_revalidation() {
        let mut runtime = DiagnosticRuntimeV1::bootstrap(1).unwrap();
        let mut consumer = runtime.take_consumer().unwrap();
        let installed = install_worker_diagnostics_v1(runtime.take_worker(0).unwrap()).unwrap();
        let now = Instant::now();
        let rate = CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
        let period = Duration::from_nanos(1_000_000_000 / u64::from(rate));
        let deadline = now + period;
        let mut schedule =
            IcmpRealtimeScheduleV1::new(rate, 0, 1, UtcPhaseAnchorV1::modeled(0, now), now)
                .unwrap();
        let prepared = deadline + Duration::from_micros(10);
        let revalidated = deadline + Duration::from_micros(20);
        let terminal = deadline + Duration::from_micros(30);
        schedule
            .timing_capture
            .observe_for_test(0, &ControlledClock(deadline));
        schedule
            .timing_capture
            .observe_for_test(1, &ControlledClock(prepared));
        schedule
            .timing_capture
            .observe_for_test(4, &ControlledClock(prepared));
        schedule
            .timing_capture
            .observe_for_test(5, &ControlledClock(revalidated));
        let mut returned = None;
        let due = schedule
            .claim_due_owned(revalidated, &mut returned)
            .unwrap();
        assert!(matches!(
            due.authorize_preparation_with_clock_for_test(prepared, &ControlledClock(terminal)),
            Err(IcmpSlotAuthorizationFailureV1::PreparationGuardClosed { .. })
        ));
        returned.unwrap().finish_timing_summary((0, 0));
        installed.finish().unwrap().seal();
        let rows = consumer.drain_timing_records_for_test();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].primary, 1);
        assert_eq!(
            rows[0].stage_timestamps_ns[1],
            period.as_nanos() as u64 + 10_000
        );
        assert_eq!(
            rows[0].stage_timestamps_ns[5],
            period.as_nanos() as u64 + 20_000
        );
        assert_eq!(rows[0].terminal_at_ns, period.as_nanos() as u64 + 30_000);
        runtime.take_stats_output().unwrap().terminal_release();
        runtime.take_supervisor().unwrap().finish();
        runtime.seal_unclaimed().unwrap();
        consumer.finish_for_test();
    }

    #[test]
    #[doc = "pkthere-evidence|retained-missed-slot-idle-tuning-return|ICMP-TIMING-CERTIFICATION-001|production-core|native|net::packet_transaction::pacing::timing_record::tests::missed_retained_assignment_releases_only_its_old_tuning_marker"]
    fn missed_retained_assignment_releases_only_its_old_tuning_marker() {
        let now = Instant::now();
        let mut schedule = IcmpRealtimeScheduleV1::new(
            CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1,
            0,
            1,
            UtcPhaseAnchorV1::modeled(0, now),
            now,
        )
        .unwrap();
        schedule.bind_retained_preparation();
        let slot = schedule.timeline.next_index();
        let observed = schedule
            .anchor
            .monotonic_at(schedule.window_end_utc(slot).unwrap())
            .unwrap()
            + Duration::from_nanos(1);
        schedule.acknowledge_missed_slot(slot, observed).unwrap();
        assert!(schedule.retained_preparation.is_none());
        assert_eq!(schedule.timeline.next_index(), slot + 1);
        let publication =
            PublishedIcmpTimingV1::acquire(&AtomicU64::new(IcmpTimingWriterCoreV1::INITIAL_WORD))
                .unwrap();
        schedule.adopt_timing_at_idle_boundary(publication);
        assert_eq!(schedule.tuning_generation, 1);
        assert_eq!(schedule.evidence.assigned_slots, 1);
        assert_eq!(schedule.evidence.missed_before_service, 1);
    }

    #[test]
    fn descheduled_owner_counts_every_skipped_assignment_from_the_deadline() {
        for mode in [WorkerFlowMode::SingleFlow, WorkerFlowMode::SharedFlow] {
            let now = Instant::now();
            let mut schedule = IcmpRealtimeScheduleV1::new_for_topology(
                CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1,
                1,
                3,
                mode,
                UtcPhaseAnchorV1::modeled(0, now),
                now,
            )
            .expect("owner timeline");
            let observed = now + Duration::from_micros(10_100);
            let IcmpSlotPollV1::Missed { slot } =
                schedule.poll(observed).expect("late observation")
            else {
                panic!("expected descheduling")
            };
            schedule
                .acknowledge_missed_slot(slot, observed)
                .expect("compact range finality");
            let expected = if mode == WorkerFlowMode::SharedFlow {
                3
            } else {
                9
            };
            let evidence = schedule.audit_evidence();
            assert_eq!(evidence.assigned_slots, expected);
            assert_eq!(evidence.missed_before_service, expected);
            assert_eq!(evidence.maximum_lateness_ns, 9_100_000);
            assert_eq!(
                evidence.preparation_misses, 0,
                "no invented preparation cause"
            );
            assert!(matches!(
                schedule.poll(observed).expect("latest window remains open"),
                IcmpSlotPollV1::Due
            ));
            // Deadline 10 ms has been reached, but its immutable window remains
            // open. This unactivated timeline component must retain that pending
            // assignment rather than manufacture a serving claim or skip it.
            assert!(
                schedule.anchor.utc_at(observed).unwrap()
                    <= schedule
                        .window_end_utc(schedule.timeline.next_index())
                        .unwrap()
            );
            assert_eq!(evidence.on_time_submissions, 0);
        }
    }

    #[test]
    #[doc = "pkthere-allocation-supplement|missed-range-terminal-window-v1"]
    fn missed_range_keeps_the_latest_unexpired_window_for_its_own_terminal() {
        let window_ns = u64::try_from(SYNC_SUBMISSION_WINDOW_V1.as_nanos()).unwrap();
        for offset_ns in [0, 79_601, 195_997, window_ns, window_ns + 1] {
            let mut runtime = DiagnosticRuntimeV1::bootstrap(1).unwrap();
            let mut consumer = runtime.take_consumer().unwrap();
            let installed = install_worker_diagnostics_v1(runtime.take_worker(0).unwrap()).unwrap();
            let origin = Instant::now();
            let rate = CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
            let mut schedule = IcmpRealtimeScheduleV1::new(
                rate,
                0,
                1,
                UtcPhaseAnchorV1::modeled(0, origin),
                origin,
            )
            .unwrap();
            let first = schedule.timeline.next_index();
            let live = first + 5;
            let observed = schedule
                .anchor
                .monotonic_at(schedule.timeline.deadline(live).unwrap())
                .unwrap()
                + Duration::from_nanos(offset_ns);
            let includes_latest = u64::from(offset_ns > window_ns);
            let (result, allocations) =
                count_allocations(|| schedule.acknowledge_missed_slot(first, observed));
            result.unwrap();
            assert_eq!(allocations, 0);
            assert_eq!(schedule.timeline.next_index(), live + includes_latest);
            assert_eq!(
                schedule.audit_evidence().assigned_slots,
                5 + includes_latest
            );
            let rows = consumer.drain_timing_records_for_test();
            assert_eq!(
                rows.iter().map(|row| row.slot_count).sum::<u64>(),
                5 + includes_latest
            );
            for row in rows {
                let last_window =
                    row.window_end_ns + (row.slot_count - 1) * row.slot_stride * row.period_ns;
                assert!(
                    last_window < row.terminal_at_ns,
                    "every skipped window must actually have expired at observation"
                );
            }
            schedule.finish_timing_summary((0, 0));
            installed.finish().unwrap().seal();
            runtime.take_stats_output().unwrap().terminal_release();
            runtime.take_supervisor().unwrap().finish();
            runtime.seal_unclaimed().unwrap();
            consumer.finish_for_test();
        }
    }

    #[test]
    fn receive_rejection_capture_is_bounded_and_cleared_by_slot_finality() {
        let now = Instant::now();
        let rate = CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
        let period = Duration::from_nanos(1_000_000_000 / u64::from(rate));
        let mut schedule =
            IcmpRealtimeScheduleV1::new(rate, 0, 1, UtcPhaseAnchorV1::modeled(0, now), now)
                .unwrap();
        let slot = schedule.timeline.next_index();
        let cutoff = now + period - Duration::from_micros(5);
        assert!(
            schedule
                .admit_received_packet_parse_with_clock(&ControlledClock(
                    cutoff - Duration::from_nanos(1)
                ),)
                .unwrap()
        );
        for offset in 0..5 {
            assert!(
                !schedule
                    .admit_received_packet_parse_with_clock(&ControlledClock(
                        cutoff + Duration::from_nanos(offset)
                    ),)
                    .unwrap()
            );
        }
        assert_eq!(schedule.evidence.busy_stage_misses, 5);
        assert_eq!(schedule.evidence.timing_evidence_overflow, 1);
        assert_eq!(schedule.receive_overruns.count, 5);
        assert_eq!(schedule.receive_overruns.events.iter().flatten().count(), 4);
        assert!(
            schedule
                .receive_overruns
                .events
                .iter()
                .flatten()
                .all(|(_, observed, latest)| *latest == cutoff && *observed >= *latest)
        );
        schedule
            .acknowledge_missed_slot(
                slot,
                now + period + SYNC_SUBMISSION_WINDOW_V1 + Duration::from_nanos(1),
            )
            .unwrap();
        assert_eq!(schedule.receive_overruns.count, 0);
        assert!(schedule.receive_overruns.events.iter().all(Option::is_none));
        assert_eq!(
            schedule.evidence.busy_stage_misses, 5,
            "slot transition cannot reset aggregate crossing evidence"
        );
    }

    #[test]
    #[doc = "pkthere-evidence|causal-slot-primary-categories|ICMP-TIMING-CERTIFICATION-001|production-core|native|net::packet_transaction::pacing::timing_record::tests::actual_slot_terminal_classifies_each_causal_stage_once"]
    fn actual_slot_terminal_classifies_each_causal_stage_once() {
        for category in 0..7 {
            let now = Instant::now();
            let mut schedule = IcmpRealtimeScheduleV1::new(
                CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1,
                0,
                1,
                UtcPhaseAnchorV1::modeled(0, now),
                now,
            )
            .unwrap();
            let slot = schedule.timeline.next_index();
            let deadline = schedule
                .anchor
                .monotonic_at(schedule.timeline.deadline(slot).unwrap())
                .unwrap();
            let end = schedule
                .anchor
                .monotonic_at(schedule.window_end_utc(slot).unwrap())
                .unwrap();
            let before = deadline - Duration::from_micros(10);
            let late = end + Duration::from_nanos(1);
            schedule
                .timing_capture
                .observe_for_test(0, &ControlledClock(now));
            schedule
                .timing_capture
                .observe_for_test(1, &ControlledClock(before));
            for stage in [4, 5, 6, 7] {
                schedule
                    .timing_capture
                    .observe_for_test(stage, &ControlledClock(deadline));
            }
            if category == 2 {
                schedule
                    .timing_capture
                    .observe_for_test(2, &ControlledClock(before));
                schedule
                    .timing_capture
                    .observe_for_test(3, &ControlledClock(late));
            }
            if category == 3 {
                schedule
                    .timing_capture
                    .observe_for_test(5, &ControlledClock(late));
            }
            if category == 4 {
                schedule
                    .timing_capture
                    .observe_for_test(7, &ControlledClock(late));
            }
            if category == 6 {
                schedule.acknowledge_missed_slot(slot, late).unwrap();
            } else {
                let mut returned = None;
                let due = schedule.claim_due_owned(deadline, &mut returned).unwrap();
                if category == 1 {
                    let _terminal = due.complete_backend_preparation_rejected().unwrap();
                } else {
                    let authorized = due.authorize_syscall_at(before).unwrap();
                    match authorized.enter_backend_with_clock(&ControlledClock(if category == 0 {
                        deadline
                    } else {
                        late
                    })) {
                        Ok(entered) => {
                            let _terminal = entered.complete_after_backend_return().unwrap();
                        }
                        Err(IcmpSlotAuthorizationFailureV1::WindowExpired { .. }) => {}
                        Err(_) => panic!("unexpected causal terminal"),
                    }
                }
                schedule = returned.unwrap();
            }
            let audit = schedule.audit_evidence();
            let primary = [
                audit.on_time_submissions,
                audit.preparation_misses,
                audit.wake_late,
                audit.revalidation_late,
                audit.descriptor_acquire_late,
                audit.backend_submission_misses,
                audit.missed_before_service,
            ];
            assert_eq!(
                primary.iter().sum::<u64>(),
                1,
                "exactly one primary category"
            );
            assert_eq!(primary[category], 1, "wrong primary category {category}");
            assert_eq!(audit.assigned_slots, 1);
            assert_eq!(
                audit.timing_evidence_overflow, 1,
                "missing observation sink must invalidate evidence"
            );
        }
    }

    #[test]
    #[doc = "pkthere-evidence|missed-claim-causal-stage|ICMP-TIMING-CERTIFICATION-001|production-core|native|net::packet_transaction::pacing::timing_record::tests::missed_claim_preserves_actual_stage_cause_and_skipped_assignments"]
    fn missed_claim_preserves_actual_stage_cause_and_skipped_assignments() {
        for stage in [3, 5, 7] {
            let now = Instant::now();
            let mut schedule = IcmpRealtimeScheduleV1::new(
                CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1,
                0,
                1,
                UtcPhaseAnchorV1::modeled(0, now),
                now,
            )
            .unwrap();
            schedule.bind_retained_preparation();
            let slot = schedule.timeline.next_index();
            let end = schedule
                .anchor
                .monotonic_at(schedule.window_end_utc(slot).unwrap())
                .unwrap();
            if stage == 3 {
                schedule
                    .timing_capture
                    .observe_for_test(2, &ControlledClock(now));
            }
            schedule
                .timing_capture
                .observe_for_test(stage, &ControlledClock(end + Duration::from_nanos(1)));
            let observed = end
                + Duration::from_nanos(
                    2_000_000_000 / u64::from(CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1) + 1,
                );
            schedule.acknowledge_missed_slot(slot, observed).unwrap();
            let evidence = schedule.audit_evidence();
            assert_eq!(evidence.assigned_slots, 3);
            assert_eq!(evidence.missed_before_service, 2);
            assert_eq!(
                [
                    evidence.wake_late,
                    evidence.revalidation_late,
                    evidence.descriptor_acquire_late
                ],
                match stage {
                    3 => [1, 0, 0],
                    5 => [0, 1, 0],
                    _ => [0, 0, 1],
                },
                "an actual entered stage is not an unserviced skipped assignment",
            );
            assert!(schedule.retained_preparation.is_none());
        }
    }
}

impl IcmpRealtimeScheduleV1 {
    pub(in crate::net::packet_transaction) fn timing_capture(
        &mut self,
    ) -> &mut IcmpTimingCaptureV1 {
        self.timing_capture.bind_initial_leads([
            self.tuning_settings.preparation_ns(),
            self.tuning_settings.wake_ns(),
        ]);
        &mut self.timing_capture
    }

    pub(super) fn observe_central_timing_adoption(&mut self, before: [u64; 2]) {
        self.timing_capture.observe_central_adoption(
            before,
            [
                self.tuning_settings.preparation_ns(),
                self.tuning_settings.wake_ns(),
            ],
        );
    }

    pub(super) fn publish_timing_terminal(
        &mut self,
        slot: u64,
        slot_count: u64,
        primary: u8,
        terminal_at: Instant,
    ) -> Result<(), IcmpRealtimeScheduleErrorV1> {
        let capture = std::mem::take(&mut self.timing_capture);
        let receive_overruns = std::mem::take(&mut self.receive_overruns);
        if !self.service_activated {
            return Ok(());
        }
        let lead_after_ns = [
            self.tuning_settings.preparation_ns(),
            self.tuning_settings.wake_ns(),
        ];
        let mut record = IcmpTimingSlotRecordV1 {
            owner: self.owner.worker_pair,
            slot,
            slot_count,
            slot_stride: self.assignment.stride(),
            period_ns: 1_000_000_000 / self.evidence.configured_pps,
            tuning_generation: self.tuning_generation,
            deadline_ns: self.timeline.deadline(slot)?,
            window_end_ns: self.window_end_utc(slot)?,
            terminal_at_ns: self.anchor.utc_at(terminal_at)?,
            stage_timestamps_ns: [0; ICMP_TIMING_RECORD_STAGE_COUNT_V1],
            stage_presence: 0,
            post_wait_timestamps_ns: [0; 4],
            post_wait_presence: 0,
            primary,
            secondary: 0,
            receive_overrun_count: receive_overruns.count,
            receive_overrun_events_ns: [[0; 2]; ICMP_RECEIVE_OVERRUN_EVENT_CAPACITY_V1],
            receive_overrun_stage_ids: [0; ICMP_RECEIVE_OVERRUN_EVENT_CAPACITY_V1],
            lead_used_ns: [0; 2],
            lead_before_ns: [0; 2],
            lead_after_ns,
            adaptation_reason: 0,
        };
        if receive_overruns.count != 0 {
            record.secondary |= ICMP_RECEIVE_OVERRUN_SECONDARY_BIT_V1;
            for ((output, stage_id), event) in record
                .receive_overrun_events_ns
                .iter_mut()
                .zip(record.receive_overrun_stage_ids.iter_mut())
                .zip(receive_overruns.events)
            {
                if let Some((stage, observed, cutoff)) = event {
                    *output = [self.anchor.utc_at(observed)?, self.anchor.utc_at(cutoff)?];
                    *stage_id = stage as u8;
                }
            }
        }
        capture.project_record(&mut record, self.anchor)?;
        if !matches!(
            publish_icmp_timing_record(record),
            TimingEvidencePublishV1::Recorded
        ) {
            self.evidence.timing_evidence_overflow = self
                .evidence
                .timing_evidence_overflow
                .checked_add(1)
                .ok_or(IcmpRealtimeScheduleErrorV1::DeadlineExhausted)?;
            self.incomplete = true;
        }
        Ok(())
    }
}
