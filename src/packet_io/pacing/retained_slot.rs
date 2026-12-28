//! The prepared frame and the exact schedule remain one owner while waiting.
use super::{
    IcmpPacketStageV1, IcmpRealtimeScheduleErrorV1, IcmpRealtimeScheduleV1, IcmpSlotPollV1,
};
#[cfg(test)]
use crate::atomic_core::MonotonicClockV1;
use crate::atomic_core::PublishedIcmpTimingV1;
use crate::net::packet_transaction::IcmpReceiveStartGateV1;
use crate::net::packet_transaction::client_loop::ClientSchedulingClockV1;
#[cfg(test)]
use crate::net::payload::RetainedPreparedDataProtocolV1;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use pkthere_runtime_profile::IcmpTimingOverrunStageV1;
use pkthere_runtime_profile::IcmpTimingTuningProfileV1;
#[cfg(test)]
use std::mem::ManuallyDrop;
use std::time::{Duration, Instant};

/// A packet-stage borrower cannot claim, replace or terminalize a slot.
#[must_use = "packet-stage budget must gate one bounded operation"]
pub(in crate::net::packet_transaction) struct IcmpPacketStageBudgetV1<'schedule> {
    schedule: &'schedule mut IcmpRealtimeScheduleV1,
    clock: ClientSchedulingClockV1,
}

impl IcmpRealtimeScheduleV1 {
    pub(crate) fn wait_before_guard(
        &mut self,
        now: Instant,
    ) -> Result<Duration, IcmpRealtimeScheduleErrorV1> {
        match self.poll(now)? {
            IcmpSlotPollV1::BeforeGuard { wait } => Ok(wait
                // Stop entering the OS wait one wake-lead before preparation
                // becomes eligible. The worker still runs ordinary bounded
                // iterations in this interval; preparation eligibility and
                // the hard guard remain unchanged. Waiting until the exact
                // preparation boundary let one late timer resumption skip the
                // entire persistent-preparation opportunity.
                .saturating_sub(
                    self.profile
                        .prestage_margin
                        .saturating_add(self.wake_margin),
                )
                .min(Duration::from_nanos(
                    IcmpTimingTuningProfileV1::TIMER_CHUNK_NS,
                ))),
            IcmpSlotPollV1::Guard { .. } | IcmpSlotPollV1::Due | IcmpSlotPollV1::Missed { .. } => {
                Ok(Duration::ZERO)
            }
        }
    }

    /// Preparation has its own profile-derived interval and is deliberately
    /// not delayed until the final hybrid-spin phase.  The exact retained
    /// control/data obligation, socket lease, protocol/completion reservation,
    /// and immutable wire representation are built during this interval.
    pub(crate) fn slot_ready_for_prestage(
        &mut self,
        now: Instant,
    ) -> Result<bool, IcmpRealtimeScheduleErrorV1> {
        Ok(match self.poll(now)? {
            IcmpSlotPollV1::BeforeGuard { wait } => {
                let eligible = wait <= self.profile.prestage_margin;
                if eligible {
                    self.timing_capture().prestage_became_eligible();
                }
                eligible
            }
            IcmpSlotPollV1::Guard { .. } | IcmpSlotPollV1::Due | IcmpSlotPollV1::Missed { .. } => {
                true
            }
        })
    }
    pub(in crate::net::packet_transaction) fn adopt_timing_at_idle_boundary(
        &mut self,
        publication: PublishedIcmpTimingV1,
    ) {
        if self.claimed || self.retained_preparation.is_some() {
            fatal_invariant_or_shutdown_static("tuning adoption attempted during armed slot");
        }
        let before = [
            self.tuning_settings.preparation_ns(),
            self.tuning_settings.wake_ns(),
        ];
        if publication.adopt(&mut self.tuning_generation, &mut self.tuning_settings) {
            self.observe_central_timing_adoption(before);
            self.profile.prestage_margin =
                Duration::from_nanos(self.tuning_settings.preparation_ns());
            self.wake_margin = Duration::from_nanos(self.tuning_settings.wake_ns());
            self.timing_feedback.reset(self.tuning_settings);
        }
    }

    pub(in crate::net::packet_transaction) fn retained_wait_before_guard(
        &mut self,
        now: Instant,
    ) -> Result<Duration, IcmpRealtimeScheduleErrorV1> {
        Ok(match self.poll(now)? {
            IcmpSlotPollV1::BeforeGuard { wait } => {
                wait.saturating_sub(self.wake_margin)
                    .min(Duration::from_nanos(
                        IcmpTimingTuningProfileV1::TIMER_CHUNK_NS,
                    ))
            }
            _ => Duration::ZERO,
        })
    }
    pub(in crate::net::packet_transaction) fn bind_retained_preparation(&mut self) {
        if self.claimed || self.retained_preparation.is_some() {
            fatal_invariant_or_shutdown_static("prepared slot already holds a reservation");
        }
        let now = Instant::now();
        self.retained_preparation = Some((self.timeline.next_index(), now));
        self.timing_capture.preparation_completed(now);
    }

    pub(in crate::net::packet_transaction) fn cancel_retained_preparation(self) -> Self {
        let clock = self.scheduling_clock;
        self.cancel_retained_with_clock(&clock)
    }

    pub(in crate::net::packet_transaction) fn bind_worker_scheduling_clock(
        &mut self,
        clock: ClientSchedulingClockV1,
    ) {
        self.scheduling_clock = clock;
    }

    pub(in crate::net::packet_transaction) fn packet_stage_budget(
        &mut self,
    ) -> IcmpPacketStageBudgetV1<'_> {
        IcmpPacketStageBudgetV1 {
            schedule: self,
            clock: Default::default(),
        }
    }
}

impl IcmpPacketStageBudgetV1<'_> {
    pub(in crate::net::packet_transaction) fn with_worker_clock(
        mut self,
        clock: ClientSchedulingClockV1,
    ) -> Self {
        self.clock = clock;
        self
    }
    pub(in crate::net::packet_transaction) fn receive_start_gate(
        &mut self,
    ) -> Result<IcmpReceiveStartGateV1, IcmpRealtimeScheduleErrorV1> {
        let deadline = self.schedule.anchor.monotonic_at(
            self.schedule
                .timeline
                .deadline(self.schedule.timeline.next_index())?,
        )?;
        let latest_start = deadline
            .checked_sub(
                self.schedule.profile.slot_guard
                    + self
                        .schedule
                        .profile
                        .stage_bound(IcmpPacketStageV1::Receive),
            )
            .ok_or(IcmpRealtimeScheduleErrorV1::DeadlineExhausted)?;
        Ok(IcmpReceiveStartGateV1 {
            latest_start,
            clock: self.clock,
        })
    }
    #[cfg(test)]
    pub(in crate::net::packet_transaction) fn permits_packet_stage(
        &mut self,
        stage: IcmpPacketStageV1,
        now: Instant,
    ) -> Result<bool, IcmpRealtimeScheduleErrorV1> {
        self.schedule.permits_packet_stage(stage, now)
    }

    pub(in crate::net::packet_transaction) fn admit_received_packet_parse(
        &mut self,
    ) -> Result<bool, IcmpRealtimeScheduleErrorV1> {
        self.schedule
            .admit_received_packet_parse_with_clock(&self.clock)
    }

    pub(in crate::net::packet_transaction) fn admit_received_packet_stage(
        &mut self,
        stage: IcmpTimingOverrunStageV1,
    ) -> Result<bool, IcmpRealtimeScheduleErrorV1> {
        self.schedule
            .admit_received_packet_stage_with_clock(stage, &self.clock)
    }
}

#[cfg(test)]
#[must_use = "fixture protocol and schedule must be consumed"]
pub(in crate::net::packet_transaction) struct RetainedIcmpSlotV1<'anchor> {
    schedule: ManuallyDrop<Option<IcmpRealtimeScheduleV1>>,
    prepared: ManuallyDrop<Option<RetainedPreparedDataProtocolV1<'anchor>>>,
}

#[cfg(test)]
impl<'anchor> RetainedIcmpSlotV1<'anchor> {
    #[cfg(loom)]
    pub(in crate::net::packet_transaction) fn requires_immediate_service(
        &mut self,
        now: Instant,
    ) -> bool {
        !matches!(self.poll(now), Ok(IcmpSlotPollV1::BeforeGuard { .. }))
    }
    pub(in crate::net::packet_transaction) fn packet_stage_budget(
        &mut self,
    ) -> IcmpPacketStageBudgetV1<'_> {
        self.schedule
            .as_mut()
            .unwrap_or_else(|| fatal_invariant_or_shutdown_static("retained slot lost schedule"))
            .packet_stage_budget()
    }
    pub(in crate::net::packet_transaction) fn bind_completed_preparation(
        mut schedule: IcmpRealtimeScheduleV1,
        prepared: RetainedPreparedDataProtocolV1<'anchor>,
    ) -> Self {
        // Only complete encoded protocol custody can reach this clock sample.
        // No caller-supplied timestamp, generation or terminal cause is accepted.
        schedule.bind_retained_preparation();
        Self {
            schedule: ManuallyDrop::new(Some(schedule)),
            prepared: ManuallyDrop::new(Some(prepared)),
        }
    }

    pub(in crate::net::packet_transaction) fn poll(
        &mut self,
        now: Instant,
    ) -> Result<IcmpSlotPollV1, IcmpRealtimeScheduleErrorV1> {
        self.schedule
            .as_mut()
            .unwrap_or_else(|| fatal_invariant_or_shutdown_static("retained slot lost schedule"))
            .poll(now)
    }

    fn cancel_with_clock(
        mut self,
        clock: &impl MonotonicClockV1<Instant = Instant, Duration = Duration>,
    ) -> IcmpRealtimeScheduleV1 {
        self.prepared
            .take()
            .unwrap_or_else(|| fatal_invariant_or_shutdown_static("retained slot lost protocol"))
            .cancel();
        let schedule = self
            .schedule
            .take()
            .unwrap_or_else(|| fatal_invariant_or_shutdown_static("retained slot lost schedule"));
        schedule.cancel_retained_with_clock(clock)
    }
}

#[cfg(test)]
mod tests {
    use super::{IcmpRealtimeScheduleV1, RetainedIcmpSlotV1};
    #[cfg(not(loom))]
    use crate::allocation_test_support::count_allocations;
    use crate::atomic_core::IcmpTimingSettingsV1;
    use crate::atomic_core::MonotonicClockV1;
    use crate::cli::SupportedProtocol::ICMP;
    use crate::net::framing_shim::SessionId;
    use crate::net::icmp_sequence::{
        IcmpSequenceArenaOwnerV1, WorkerIcmpSequenceCapabilityV1, install_outbound_request_session,
    };
    use crate::net::packet_transaction::context::StableProtocolReservationV1;
    #[cfg(not(loom))]
    use crate::net::packet_transaction::pacing::IcmpSlotPollV1;
    use crate::net::packet_transaction::pacing::{IcmpPacketStageV1, UtcPhaseAnchorV1};
    use crate::net::payload::{PayloadEvent, prepare_outbound_data_event};
    use pkthere_runtime_profile::CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
    #[cfg(not(loom))]
    use pkthere_runtime_profile::IcmpTimingTuningProfileV1;
    #[cfg(not(loom))]
    use pkthere_runtime_profile::SYNC_SUBMISSION_WINDOW_V1;
    use pkthere_socket_policy::v1::{IcmpChecksumMode, IpHeaderMode, SocketSendPolicy};
    use socket2::SockAddr;
    use std::net::SocketAddr;
    use std::time::{Duration, Instant};

    struct FixedClock(Instant);

    impl MonotonicClockV1 for FixedClock {
        type Instant = Instant;
        type Duration = Duration;

        fn sample(&self) -> Instant {
            self.0
        }

        fn checked_add(&self, instant: Instant, duration: Duration) -> Option<Instant> {
            instant.checked_add(duration)
        }
    }

    fn retained_slot_fixture(
        anchor: &WorkerIcmpSequenceCapabilityV1,
    ) -> (RetainedIcmpSlotV1<'_>, Instant) {
        retained_slot_fixture_with_settings(anchor, IcmpTimingSettingsV1::INITIAL)
    }

    fn retained_slot_fixture_with_settings(
        anchor: &WorkerIcmpSequenceCapabilityV1,
        settings: IcmpTimingSettingsV1,
    ) -> (RetainedIcmpSlotV1<'_>, Instant) {
        let session = SessionId::new(713).expect("session");
        let event = PayloadEvent::user_payload_plain(ICMP, b"stable retained bytes");
        let destination = SockAddr::from(SocketAddr::from(([127, 0, 0, 1], 0)));
        let protocol =
            prepare_outbound_data_event(&event, 2107, true, 2107, Some(session), None, anchor)
                .expect("prepare metadata")
                .bind_protocol(true, false)
                .acquire_protocol()
                .expect("reserve exactly once")
                .seal_without_relay()
                .retain_prepared(
                    &destination,
                    SocketSendPolicy {
                        icmp_checksum: IcmpChecksumMode::ApplicationComputed,
                        ip_header: IpHeaderMode::PayloadOnly,
                    },
                    None,
                )
                .expect("retain complete framing");
        let now = Instant::now();
        let mut schedule = IcmpRealtimeScheduleV1::new(
            CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1,
            0,
            1,
            UtcPhaseAnchorV1::modeled(0, now),
            now,
        )
        .expect("schedule");
        schedule.apply_local_timing(settings);
        schedule.service_activated = true;
        let period = Duration::from_nanos(
            1_000_000_000 / u64::from(CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1),
        );
        let deadline = now + period;
        let before_guard = deadline - period / 8;
        (
            RetainedIcmpSlotV1::bind_completed_preparation(schedule, protocol),
            before_guard,
        )
    }

    #[cfg(not(loom))]
    #[test]
    #[doc = "pkthere-allocation-supplement|bounded-schedule-wait-chunks-v1"]
    fn actual_schedule_waits_are_bounded_chunks_without_moving_deadlines_or_guards() {
        let now = Instant::now();
        let mut schedule = IcmpRealtimeScheduleV1::new(
            CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1,
            0,
            1,
            UtcPhaseAnchorV1::modeled(0, now),
            now,
        )
        .unwrap();
        let deadline = now + Duration::from_millis(1);
        let chunk = Duration::from_nanos(IcmpTimingTuningProfileV1::TIMER_CHUNK_NS);
        let preparation_cutoff = deadline
            - schedule.profile.slot_guard
            - schedule.profile.prestage_margin
            - schedule.wake_margin;
        let retained_cutoff = deadline - schedule.profile.slot_guard - schedule.wake_margin;
        assert!(preparation_cutoff.duration_since(now) > chunk);
        let ((), allocations) = count_allocations(|| {
            for quantum in 0..=64 {
                let at =
                    now + Duration::from_nanos(quantum * IcmpTimingTuningProfileV1::QUANTUM_NS);
                let idle_wait = schedule.wait_before_guard(at).unwrap();
                let retained_wait = schedule.retained_wait_before_guard(at).unwrap();
                assert_eq!(
                    idle_wait,
                    chunk.min(preparation_cutoff.saturating_duration_since(at))
                );
                assert_eq!(
                    retained_wait,
                    chunk.min(retained_cutoff.saturating_duration_since(at))
                );
            }
        });
        assert_eq!(allocations, 0);
        assert_eq!(schedule.timeline.next_index(), 1);
        assert_eq!(schedule.audit_evidence().assigned_slots, 0);
        assert_eq!(schedule.profile.slot_guard, Duration::from_nanos(2_000));
        assert_eq!(
            schedule.profile.submission_jitter,
            SYNC_SUBMISSION_WINDOW_V1
        );
    }

    #[cfg(not(loom))]
    #[test]
    #[doc = "pkthere-evidence|retained-cancellation-independent-of-preparation-lead|ICMP-SLOT-CONSUMING-TRANSACTION-001|production-core|native|net::packet_transaction::pacing::retained_slot::tests::retained_cancellation_does_not_reenter_fresh_preparation_admission"]
    #[doc = "pkthere-allocation-supplement|retained-slot-cancellation-no-reprepare-v1"]
    fn retained_cancellation_does_not_reenter_fresh_preparation_admission() {
        let maximum = IcmpTimingSettingsV1::new(
            IcmpTimingTuningProfileV1::PREPARATION_MAX,
            IcmpTimingTuningProfileV1::WAKE_INITIAL,
        )
        .unwrap();
        for lead in [Duration::from_micros(400), Duration::from_micros(600)] {
            let arena = IcmpSequenceArenaOwnerV1::new();
            let anchor = arena.worker_capability();
            install_outbound_request_session(&arena, SessionId::new(713).unwrap()).unwrap();
            let (retained, before_guard) = retained_slot_fixture_with_settings(&anchor, maximum);
            let period = Duration::from_nanos(
                1_000_000_000 / u64::from(CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1),
            );
            let cancelled_at = before_guard + period / 8 - lead;
            let (schedule, allocations) =
                count_allocations(|| retained.cancel_with_clock(&FixedClock(cancelled_at)));
            assert_eq!(allocations, 0);
            assert_eq!(schedule.timeline.next_index(), 2);
            assert_eq!(schedule.audit_evidence().assigned_slots, 1);
            assert_eq!(schedule.audit_evidence().preparation_misses, 1);
            assert_eq!(schedule.audit_evidence().on_time_submissions, 0);
            assert_eq!(
                schedule.tuning_settings, maximum,
                "invalidation is not evidence that preparation lead was too short"
            );
            assert!(schedule.retained_preparation.is_none());
            anchor.retire_control_plane();
        }
    }

    #[cfg(not(loom))]
    #[test]
    #[should_panic(expected = "fresh admission rejected an already-owned cancellation")]
    #[doc = "pkthere-evidence|retained-cancellation-fresh-admission-weakened|ICMP-SLOT-CONSUMING-TRANSACTION-001|negative-control|native|net::packet_transaction::pacing::retained_slot::tests::weakened_cancellation_requiring_fresh_admission_rejects_retained_owner"]
    fn weakened_cancellation_requiring_fresh_admission_rejects_retained_owner() {
        let arena = IcmpSequenceArenaOwnerV1::new();
        let anchor = arena.worker_capability();
        install_outbound_request_session(&arena, SessionId::new(713).unwrap()).unwrap();
        let (mut retained, before_guard) = retained_slot_fixture(&anchor);
        let at = before_guard - Duration::from_micros(400);
        let schedule = retained.schedule.take().unwrap();
        let mut returned = None;
        let rejected = schedule
            .claim_due_owned_or_restore(at, &mut returned)
            .is_err();
        *retained.schedule = Some(returned.unwrap());
        let completed = retained.cancel_with_clock(&FixedClock(at));
        assert_eq!(completed.audit_evidence().assigned_slots, 1);
        anchor.retire_control_plane();
        assert!(
            !rejected,
            "fresh admission rejected an already-owned cancellation"
        );
    }

    #[cfg(not(loom))]
    #[test]
    #[doc = "pkthere-evidence|persistent-prepared-slot-retention|ICMP-TIMING-CERTIFICATION-001|production-core|native|net::packet_transaction::pacing::retained_slot::tests::retained_preparation_services_packet_work_and_cancels_exact_slot_without_allocation"]
    fn retained_preparation_services_packet_work_and_cancels_exact_slot_without_allocation() {
        let arena = IcmpSequenceArenaOwnerV1::new();
        let anchor = arena.worker_capability();
        install_outbound_request_session(&arena, SessionId::new(713).expect("session"))
            .expect("install");
        let (mut retained, before_guard) = retained_slot_fixture(&anchor);
        assert!(matches!(
            retained.poll(before_guard).expect("poll"),
            IcmpSlotPollV1::BeforeGuard { .. }
        ));
        let (admitted, allocations) = count_allocations(|| {
            retained
                .packet_stage_budget()
                .permits_packet_stage(IcmpPacketStageV1::Admission, before_guard)
                .expect("admission")
        });
        assert!(
            admitted,
            "preparation lead must not become an exclusion window"
        );
        assert_eq!(allocations, 0);
        let (schedule, allocations) =
            count_allocations(|| retained.cancel_with_clock(&FixedClock(before_guard)));
        assert_eq!(
            allocations, 0,
            "normal cancellation is explicit and allocation-free"
        );
        let evidence = schedule.audit_evidence();
        assert_eq!(evidence.assigned_slots, 1);
        assert_eq!(evidence.on_time_submissions, 0);
        assert!(schedule.retained_preparation.is_none());
        assert_eq!(
            schedule.timeline.next_index(),
            2,
            "cancelled slot cannot reserve again"
        );
        anchor.retire_control_plane();
    }

    #[cfg(loom)]
    fn retained_guard_selection_model(restore_preparation_exclusion: bool) {
        loom::model(move || {
            let ready = loom::sync::Arc::new(loom::sync::atomic::AtomicBool::new(false));
            let published = loom::sync::Arc::clone(&ready);
            let producer = loom::thread::spawn(move || {
                published.store(true, loom::sync::atomic::Ordering::Release);
            });
            producer.join().expect("ready-work producer");
            let worker = loom::thread::Builder::new()
                .stack_size(4 * 1024 * 1024)
                .spawn(move || {
                    let arena = IcmpSequenceArenaOwnerV1::new();
                    let anchor = arena.worker_capability();
                    install_outbound_request_session(&arena, SessionId::new(713).expect("session"))
                        .expect("install");
                    let (mut retained, before_guard) = retained_slot_fixture(&anchor);
                    assert!(ready.load(loom::sync::atomic::Ordering::Acquire));
                    // The actual dispatch decision retains real reserved framing;
                    // the weakened branch restores the old preparation exclusion.
                    let immediately_serve_slot = restore_preparation_exclusion
                        || retained.requires_immediate_service(before_guard);
                    let serviced = !immediately_serve_slot
                        && retained
                            .packet_stage_budget()
                            .permits_packet_stage(IcmpPacketStageV1::Admission, before_guard)
                            .expect("stage budget");
                    let schedule = retained.cancel_with_clock(&FixedClock(before_guard));
                    assert_eq!(schedule.audit_evidence().assigned_slots, 1);
                    assert_eq!(schedule.timeline.next_index(), 2);
                    anchor.retire_control_plane();
                    serviced
                })
                .expect("worker actor");
            // Finish every real owner before the deliberate weakened assertion.
            let serviced = worker.join().expect("worker completion");
            assert!(
                serviced,
                "prepared owner starved a ready pre-guard obligation"
            );
        });
    }

    #[cfg(loom)]
    #[test]
    #[doc = "pkthere-evidence|retained-loop-guard-selection|ICMP-TIMING-CERTIFICATION-001|production-core|loom|net::packet_transaction::pacing::retained_slot::tests::retained_guard_selection_keeps_ready_work_eligible"]
    fn retained_guard_selection_keeps_ready_work_eligible() {
        retained_guard_selection_model(false);
    }

    #[cfg(loom)]
    #[test]
    #[should_panic(expected = "prepared owner starved a ready pre-guard obligation")]
    #[doc = "pkthere-evidence|retained-loop-guard-selection-weakened|ICMP-TIMING-CERTIFICATION-001|negative-control|loom|net::packet_transaction::pacing::retained_slot::tests::preparation_exclusion_starves_ready_work_exactly"]
    fn preparation_exclusion_starves_ready_work_exactly() {
        retained_guard_selection_model(true);
    }
}
