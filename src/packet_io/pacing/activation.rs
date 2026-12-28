//! Pre-service calibration owns the schedule but exposes no slot authority.
use super::{IcmpRealtimeScheduleErrorV1, IcmpRealtimeScheduleV1};
use crate::atomic_core::{IcmpTimingSettingsV1, PublishedIcmpTimingV1};
use crate::deferred_observability::{
    DiagnosticLevelV1::Debug,
    DiagnosticReasonV1::{SyncCalibration, SyncCalibrationSettings},
    publish_worker_reason,
};
use crate::net::managed_socket::observe_wake_wait;
use crate::net::payload::PreparedOutboundPayloadEvent;
use pkthere_runtime_profile::IcmpTimingTuningProfileV1;
use pkthere_socket_policy::v1::SocketSendPolicy;
use socket2::SockAddr;
use std::net::{IpAddr, UdpSocket};
use std::time::{Duration, Instant};

/// Bootstrap can distribute this owner, but cannot obtain a due-slot permit
/// from it. Calibration is the only production transition to a live schedule.
#[must_use]
#[doc = "pkthere-semantic-classification|transitive-authority-owner"]
pub(crate) struct IcmpUnstartedScheduleV1 {
    schedule: IcmpRealtimeScheduleV1,
}

impl IcmpUnstartedScheduleV1 {
    pub(super) const fn from_bootstrap(schedule: IcmpRealtimeScheduleV1) -> Self {
        Self { schedule }
    }

    pub(in crate::net::packet_transaction) fn bind_current_worker_execution_domain(&mut self) {
        self.schedule.bind_current_worker_execution_domain();
    }

    pub(in crate::net::packet_transaction) fn begin_calibration(
        self,
    ) -> Result<IcmpCalibrationV1, IcmpRealtimeScheduleErrorV1> {
        IcmpCalibrationV1::begin_at(self.schedule, Instant::now())
    }
}

/// Calibration is a fixed pre-service interval, never an evidence exclusion
/// interval on a running schedule. Its owner cannot send or claim a slot.
#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::net::packet_transaction) struct IcmpCalibrationV1 {
    schedule: IcmpRealtimeScheduleV1,
    completes_at: Instant,
    preparation_probes: u64,
    wake_probes: u64,
    timed_probes: u64,
    signalled_probes: u64,
    early_probes: u64,
    probe_pending: bool,
    maximum_preparation_ns: u64,
    maximum_wake_ns: u64,
}

#[must_use]
pub(in crate::net::packet_transaction) enum IcmpCalibrationPollV1 {
    Waiting(IcmpCalibrationV1),
    Activated(IcmpRealtimeScheduleV1),
}

impl IcmpCalibrationV1 {
    pub(in crate::net::packet_transaction) const DURATION: Duration =
        pkthere_runtime_profile::SYNC_PRE_SERVICE_CALIBRATION_V1;

    fn begin_at(
        schedule: IcmpRealtimeScheduleV1,
        now: Instant,
    ) -> Result<Self, IcmpRealtimeScheduleErrorV1> {
        if schedule.service_activated || schedule.claimed || schedule.evidence.assigned_slots != 0 {
            return Err(IcmpRealtimeScheduleErrorV1::SlotAlreadyClaimed);
        }
        Ok(Self {
            schedule,
            completes_at: now
                .checked_add(Self::DURATION)
                .ok_or(IcmpRealtimeScheduleErrorV1::ClockRangeExhausted)?,
            preparation_probes: 0,
            wake_probes: 0,
            timed_probes: 0,
            signalled_probes: 0,
            early_probes: 0,
            probe_pending: false,
            maximum_preparation_ns: 0,
            maximum_wake_ns: 0,
        })
    }

    pub(in crate::net::packet_transaction) fn prepare_probe(
        mut self,
        publication: PublishedIcmpTimingV1,
        prepared: PreparedOutboundPayloadEvent<'_>,
        destination: &SockAddr,
        policy: SocketSendPolicy,
        source_ip: Option<IpAddr>,
    ) -> Result<IcmpCalibrationPollV1, IcmpRealtimeScheduleErrorV1> {
        if self.probe_pending {
            return Err(IcmpRealtimeScheduleErrorV1::CalibrationProbeState);
        }
        self.schedule.adopt_timing_at_idle_boundary(publication);
        let now = Instant::now();
        if now >= self.completes_at {
            return self.poll_at(now);
        }
        let preparation_start = Instant::now();
        prepared
            .probe_wire_layout(destination, policy, source_ip)
            .map_err(|_| IcmpRealtimeScheduleErrorV1::RateConfigurationImpossible)?;
        self.maximum_preparation_ns = self
            .maximum_preparation_ns
            .max(super::finality::duration_ns(preparation_start.elapsed())?);
        self.preparation_probes = self
            .preparation_probes
            .checked_add(1)
            .ok_or(IcmpRealtimeScheduleErrorV1::DeadlineExhausted)?;
        self.probe_pending = true;
        Ok(IcmpCalibrationPollV1::Waiting(self))
    }

    pub(in crate::net::packet_transaction) const fn probe_pending(&self) -> bool {
        self.probe_pending
    }

    /// Called only after the complete worker releases its serving publication.
    /// The resulting observations cannot themselves activate user-service slots.
    pub(in crate::net::packet_transaction) fn finish_probe(
        &mut self,
        wake: &UdpSocket,
    ) -> Result<bool, IcmpRealtimeScheduleErrorV1> {
        if !self.probe_pending {
            return Err(IcmpRealtimeScheduleErrorV1::CalibrationProbeState);
        }
        let outcome = observe_wake_wait(
            wake,
            Duration::from_nanos(IcmpTimingTuningProfileV1::TIMER_CHUNK_NS),
        )
        .map_err(|_| IcmpRealtimeScheduleErrorV1::RateConfigurationImpossible)?;
        if let Some(overshoot) = outcome.timed_overshoot() {
            self.maximum_wake_ns = self
                .maximum_wake_ns
                .max(super::finality::duration_ns(overshoot)?);
            super::finality::increment(&mut self.timed_probes)?;
        } else if outcome.signalled() {
            super::finality::increment(&mut self.signalled_probes)?;
        } else {
            super::finality::increment(&mut self.early_probes)?;
        }
        self.wake_probes = self
            .wake_probes
            .checked_add(1)
            .ok_or(IcmpRealtimeScheduleErrorV1::DeadlineExhausted)?;
        let now = Instant::now();
        // Clock probes run only while this owner has no user-service slots.
        self.schedule
            .seek_next_assigned_after(self.schedule.anchor.utc_at(now)?)?;
        self.schedule.observe_clock_correction(now)?;
        self.schedule.activate_pending_rebase(now)?;
        self.probe_pending = false;
        Ok(outcome.signalled())
    }

    fn poll_at(
        mut self,
        now: Instant,
    ) -> Result<IcmpCalibrationPollV1, IcmpRealtimeScheduleErrorV1> {
        if now < self.completes_at {
            return Ok(IcmpCalibrationPollV1::Waiting(self));
        }
        if self.probe_pending {
            return Err(IcmpRealtimeScheduleErrorV1::CalibrationProbeState);
        }
        publish_worker_reason(
            Debug,
            SyncCalibration,
            [
                self.preparation_probes,
                self.timed_probes,
                self.maximum_preparation_ns,
                self.maximum_wake_ns,
            ],
        )
        .discard_observational();
        let settings = self.initial_settings()?;
        publish_worker_reason(
            Debug,
            SyncCalibrationSettings,
            [
                self.signalled_probes,
                self.early_probes,
                settings.preparation_ns(),
                settings.wake_ns(),
            ],
        )
        .discard_observational();
        self.schedule.tuning_settings = settings;
        self.schedule.profile.prestage_margin = Duration::from_nanos(settings.preparation_ns());
        self.schedule.wake_margin = Duration::from_nanos(settings.wake_ns());
        self.schedule.timing_feedback.reset(settings);
        // No slot exists yet: discard only pre-service observational capture,
        // so the first assigned slot records the settings it actually uses.
        self.schedule.timing_capture = Default::default();
        // Leave a complete preparation interval before the first assignment.
        // This happens once, before any assigned user-service slot exists.
        let first_preparation = now
            .checked_add(self.schedule.profile.prestage_margin)
            .and_then(|at| at.checked_add(self.schedule.profile.slot_guard))
            .ok_or(IcmpRealtimeScheduleErrorV1::ClockRangeExhausted)?;
        let utc = self.schedule.anchor.utc_at(first_preparation)?;
        self.schedule.seek_next_assigned_after(utc)?;
        self.schedule.service_activated = true;
        Ok(IcmpCalibrationPollV1::Activated(self.schedule))
    }

    fn initial_settings(&self) -> Result<IcmpTimingSettingsV1, IcmpRealtimeScheduleErrorV1> {
        if self.preparation_probes == 0 || self.timed_probes == 0 {
            return Err(IcmpRealtimeScheduleErrorV1::CalibrationNoTimedProbe);
        }
        let invalid = IcmpRealtimeScheduleErrorV1::CalibrationUnrepresentable;
        let guard = super::finality::duration_ns(self.schedule.profile.slot_guard)?;
        let wake_required = self
            .maximum_wake_ns
            .checked_add(guard)
            .and_then(|value| value.checked_add(IcmpTimingTuningProfileV1::QUANTUM_NS))
            .ok_or(invalid)?;
        let wake_cap =
            u64::from(IcmpTimingTuningProfileV1::WAKE_MAX) * IcmpTimingTuningProfileV1::QUANTUM_NS;
        let wake = quantized_requirement(
            wake_required
                .min(wake_cap)
                .max(self.schedule.tuning_settings.wake_ns()),
            IcmpTimingTuningProfileV1::WAKE_INITIAL,
        )?;
        // Pre-service maxima select bounded starting preferences, not a WCET
        // promise or a qualification gate. An outlier can exceed either tuning
        // cap without changing the raw observation or the submission window.
        // Every assigned slot after the single activation still records its
        // actual wake/preparation/backend result against its original deadline.
        // Preparation and the retained-send wake target are independent loop
        // preferences. Budget one delay before preparing, then the measured
        // encoder work, to finish before the guard. Adding the chosen wake
        // lead would count its already-budgeted delay a second time and
        // incorrectly require preparation to precede that optional wait.
        // These probes are not a WCET promise for unprobed preparation work
        // or subsequent scheduler delays; every active slot still counts.
        let preparation_required = self
            .maximum_wake_ns
            .checked_add(self.maximum_preparation_ns)
            .and_then(|value| value.checked_add(guard))
            .ok_or(invalid)?;
        let preparation_cap = u64::from(IcmpTimingTuningProfileV1::PREPARATION_MAX)
            * IcmpTimingTuningProfileV1::QUANTUM_NS;
        let preparation = quantized_requirement(
            preparation_required
                .min(preparation_cap)
                .max(self.schedule.tuning_settings.preparation_ns()),
            IcmpTimingTuningProfileV1::PREPARATION_INITIAL,
        )?;
        IcmpTimingSettingsV1::new(preparation, wake).map_err(|_| invalid)
    }
}

fn quantized_requirement(required_ns: u64, initial: u8) -> Result<u8, IcmpRealtimeScheduleErrorV1> {
    let quanta = required_ns.div_ceil(IcmpTimingTuningProfileV1::QUANTUM_NS);
    u8::try_from(quanta)
        .map(|quanta| quanta.max(initial))
        .map_err(|_| IcmpRealtimeScheduleErrorV1::CalibrationUnrepresentable)
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::{IcmpCalibrationPollV1, IcmpCalibrationV1};
    #[cfg(not(miri))]
    use crate::allocation_test_support::count_allocations;
    #[cfg(not(miri))]
    use crate::atomic_core::{IcmpTimingWriterCoreV1, PublishedIcmpTimingV1};
    #[cfg(not(miri))]
    use crate::cli::SupportedProtocol::ICMP;
    use crate::cli::WorkerFlowMode;
    #[cfg(not(miri))]
    use crate::net::framing_shim::SessionId;
    use crate::net::packet_transaction::pacing::{
        IcmpRealtimeScheduleV1, IcmpSlotPollV1, UtcPhaseAnchorV1,
    };
    #[cfg(not(miri))]
    use crate::net::payload::{PayloadEvent, prepare_outbound_payload_event};
    use pkthere_runtime_profile::{
        CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1, SYNC_SUBMISSION_WINDOW_V1,
    };
    #[cfg(not(miri))]
    use pkthere_socket_policy::v1::{
        IcmpChecksumMode::ApplicationComputed, IpHeaderMode::PayloadOnly, SocketSendPolicy,
    };
    #[cfg(not(miri))]
    use socket2::SockAddr;
    #[cfg(not(miri))]
    use std::net::{SocketAddr, UdpSocket};
    #[cfg(not(miri))]
    use std::sync::atomic::AtomicU64;
    use std::time::{Duration, Instant};

    #[cfg(not(miri))]
    #[test]
    #[doc = "pkthere-evidence|calibration-no-send-preparation-wake-probes|ICMP-TIMING-CERTIFICATION-001|production-core|native|net::packet_transaction::pacing::activation::tests::calibration_probes_encoder_and_wakeup_without_slots_reservations_or_allocation"]
    #[doc = "pkthere-allocation-supplement|pre-service-calibration-probes-v1"]
    fn calibration_probes_encoder_and_wakeup_without_slots_reservations_or_allocation() {
        let now = Instant::now();
        let schedule = IcmpRealtimeScheduleV1::new_for_topology(
            CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1,
            0,
            1,
            WorkerFlowMode::SingleFlow,
            UtcPhaseAnchorV1::modeled(0, now),
            now,
        )
        .unwrap();
        let calibration = IcmpCalibrationV1::begin_at(schedule, now).unwrap();
        let session = SessionId::new(17).unwrap();
        let event = PayloadEvent::user_payload_plain(ICMP, b"encoder-only calibration");
        let prepared =
            prepare_outbound_payload_event(&event, 7, true, 7, Some(session), None).unwrap();
        let destination = SockAddr::from(SocketAddr::from(([127, 0, 0, 1], 0)));
        let wake = UdpSocket::bind("127.0.0.1:0").unwrap();
        let policy = SocketSendPolicy {
            icmp_checksum: ApplicationComputed,
            ip_header: PayloadOnly,
        };
        let publication =
            PublishedIcmpTimingV1::acquire(&AtomicU64::new(IcmpTimingWriterCoreV1::INITIAL_WORD))
                .unwrap();
        let (result, allocations) = count_allocations(|| {
            calibration.prepare_probe(publication, prepared, &destination, policy, None)
        });
        let IcmpCalibrationPollV1::Waiting(mut calibration) = result.unwrap() else {
            panic!("probe activated service early");
        };
        assert_eq!(allocations, 0);
        assert_eq!(calibration.wake_probes, 0);
        assert!(calibration.probe_pending());
        let (result, allocations) = count_allocations(|| calibration.finish_probe(&wake));
        result.expect("actual guard-free wait probe");
        assert_eq!(allocations, 0);
        assert_eq!(calibration.preparation_probes, 1);
        assert_eq!(calibration.wake_probes, 1);
        assert_eq!(
            calibration.timed_probes + calibration.signalled_probes + calibration.early_probes,
            1
        );
        assert_eq!(calibration.schedule.evidence.assigned_slots, 0);
        assert_eq!(calibration.schedule.evidence.on_time_submissions, 0);
        assert!(!calibration.schedule.service_activated);
    }

    #[test]
    fn overcap_calibration_has_no_slots_and_active_first_miss_cannot_be_recalibrated() {
        let now = Instant::now();
        let schedule = IcmpRealtimeScheduleV1::new_for_topology(
            CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1,
            0,
            1,
            WorkerFlowMode::SingleFlow,
            UtcPhaseAnchorV1::modeled(0, now),
            now,
        )
        .expect("unstarted schedule");
        let calibration = IcmpCalibrationV1::begin_at(schedule, now).expect("calibration");
        let IcmpCalibrationPollV1::Waiting(mut calibration) = calibration
            .poll_at(now + IcmpCalibrationV1::DURATION - Duration::from_nanos(1))
            .expect("pre-service probe")
        else {
            panic!("early service activation")
        };
        assert_eq!(calibration.schedule.audit_evidence().assigned_slots, 0);
        // Deterministic activation-state fixture, not wall-clock timing evidence.
        calibration.preparation_probes = 1;
        calibration.timed_probes = 1;
        // Recorded Linux pre-service outliers exceed both tuning caps. They
        // are not assigned-slot failures or proof of future host capability.
        calibration.maximum_preparation_ns = 251_295;
        calibration.maximum_wake_ns = 29_850_727;
        assert_eq!(
            calibration.initial_settings().unwrap().preparation_ns(),
            500_000
        );
        assert_eq!(calibration.initial_settings().unwrap().wake_ns(), 250_000);
        assert_eq!(calibration.maximum_preparation_ns, 251_295);
        assert_eq!(calibration.maximum_wake_ns, 29_850_727);
        let active_at = now + IcmpCalibrationV1::DURATION;
        let IcmpCalibrationPollV1::Activated(mut schedule) = calibration
            .poll_at(active_at)
            .expect("one consuming activation")
        else {
            panic!("calibration not completed")
        };
        assert_eq!(schedule.audit_evidence().assigned_slots, 0);
        assert_eq!(
            schedule.profile.submission_jitter,
            SYNC_SUBMISSION_WINDOW_V1
        );
        assert!(matches!(
            schedule.poll(active_at).expect("future slot"),
            IcmpSlotPollV1::BeforeGuard { .. }
        ));
        assert!(
            schedule
                .publish_phase_rebase(
                    crate::net::packet_transaction::pacing::UtcPhaseRebaseV1::modeled(2, 0, now)
                )
                .is_err(),
            "active deadlines cannot be rebased between slots"
        );
        let late = active_at + Duration::from_millis(5);
        let IcmpSlotPollV1::Missed { slot } = schedule.poll(late).expect("first missed slot")
        else {
            panic!("miss was excluded")
        };
        schedule
            .acknowledge_missed_slot(slot, late)
            .expect("account first miss");
        assert!(schedule.incomplete());
        assert!(schedule.audit_evidence().assigned_slots > 0);
        assert!(
            IcmpCalibrationV1::begin_at(schedule, late).is_err(),
            "recalibration cannot hide a miss"
        );
    }

    #[test]
    fn activated_schedule_cannot_reenter_calibration_even_before_its_first_slot() {
        let now = Instant::now();
        let schedule = IcmpRealtimeScheduleV1::new_for_topology(
            CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1,
            0,
            1,
            WorkerFlowMode::SingleFlow,
            UtcPhaseAnchorV1::modeled(0, now),
            now,
        )
        .expect("unstarted schedule");
        let mut calibration = IcmpCalibrationV1::begin_at(schedule, now).expect("calibration");
        // Deterministic activation-state fixture, not wall-clock timing evidence.
        calibration.preparation_probes = 1;
        calibration.timed_probes = 1;
        let IcmpCalibrationPollV1::Activated(schedule) = calibration
            .poll_at(now + IcmpCalibrationV1::DURATION)
            .expect("activation")
        else {
            panic!("not active")
        };
        assert!(IcmpCalibrationV1::begin_at(schedule, now).is_err());
    }

    #[test]
    fn calibration_requires_timed_samples_caps_preferences_and_rejects_arithmetic_overflow() {
        let now = Instant::now();
        let schedule = IcmpRealtimeScheduleV1::new_for_topology(
            CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1,
            0,
            1,
            WorkerFlowMode::SingleFlow,
            UtcPhaseAnchorV1::modeled(0, now),
            now,
        )
        .unwrap();
        let mut calibration = IcmpCalibrationV1::begin_at(schedule, now).unwrap();
        assert_eq!(
            calibration.initial_settings(),
            Err(super::IcmpRealtimeScheduleErrorV1::CalibrationNoTimedProbe)
        );
        calibration.preparation_probes = 100;
        calibration.signalled_probes = 99;
        calibration.early_probes = 1;
        assert_eq!(
            calibration.initial_settings(),
            Err(super::IcmpRealtimeScheduleErrorV1::CalibrationNoTimedProbe)
        );
        calibration.timed_probes = 1;
        calibration.maximum_preparation_ns = 14_000;
        calibration.maximum_wake_ns = 130_000;
        let settings = calibration.initial_settings().unwrap();
        assert_eq!(settings.wake_ns(), 156_250);
        assert_eq!(settings.preparation_ns(), 250_000);
        assert_eq!(calibration.schedule.evidence.assigned_slots, 0);
        calibration.schedule.tuning_settings = super::IcmpTimingSettingsV1::new(32, 16).unwrap();
        let settings = calibration.initial_settings().unwrap();
        assert_eq!(settings.preparation_ns(), 500_000);
        assert_eq!(settings.wake_ns(), 250_000);
        calibration.maximum_wake_ns = 361_376;
        let settings = calibration.initial_settings().unwrap();
        assert_eq!(settings.preparation_ns(), 500_000);
        assert_eq!(settings.wake_ns(), 250_000);
        calibration.maximum_wake_ns = u64::MAX;
        assert_eq!(
            calibration.initial_settings(),
            Err(super::IcmpRealtimeScheduleErrorV1::CalibrationUnrepresentable)
        );
        calibration.maximum_wake_ns = 1;
        calibration.maximum_preparation_ns = u64::MAX;
        assert_eq!(
            calibration.initial_settings(),
            Err(super::IcmpRealtimeScheduleErrorV1::CalibrationUnrepresentable)
        );
    }

    #[test]
    fn calibration_caps_starting_preferences_without_mutating_raw_samples_or_submission_window() {
        let now = Instant::now();
        let schedule = IcmpRealtimeScheduleV1::new_for_topology(
            CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1,
            0,
            1,
            WorkerFlowMode::SingleFlow,
            UtcPhaseAnchorV1::modeled(0, now),
            now,
        )
        .unwrap();
        let mut calibration = IcmpCalibrationV1::begin_at(schedule, now).unwrap();
        calibration.preparation_probes = 1;
        calibration.timed_probes = 1;
        // The former feasibility gate rejected samples above 361_375ns and
        // preparation requirements above 500us. Neither pre-service boundary
        // is an assigned-slot failure: only the starting preference is capped.
        for (preparation, wake, expected_preparation) in [
            (13_417, 261_417, 281_250),
            (13_417, 361_375, 390_625),
            (13_417, 361_376, 390_625),
            (200_000, 361_375, 500_000),
            (708, 1_251_084, 500_000),
            (251_295, 29_850_727, 500_000),
        ] {
            calibration.maximum_preparation_ns = preparation;
            calibration.maximum_wake_ns = wake;
            let settings = calibration.initial_settings().unwrap();
            assert_eq!(settings.wake_ns(), 250_000);
            assert_eq!(settings.preparation_ns(), expected_preparation);
            assert_eq!(calibration.maximum_preparation_ns, preparation);
            assert_eq!(calibration.maximum_wake_ns, wake);
            assert_eq!(
                calibration.schedule.profile.submission_jitter,
                SYNC_SUBMISSION_WINDOW_V1
            );
            assert_eq!(calibration.schedule.evidence.assigned_slots, 0);
        }
        // Tuning cannot borrow or overwrite an assigned submission window.
        calibration.maximum_preparation_ns = 13_417;
        calibration.maximum_wake_ns = 261_417;
        let settings = calibration.initial_settings().unwrap();
        calibration.schedule.profile.submission_jitter = Duration::from_micros(100);
        assert_eq!(calibration.initial_settings().unwrap(), settings);
        assert_eq!(
            calibration.schedule.profile.submission_jitter,
            Duration::from_micros(100)
        );
    }

    #[test]
    fn preparation_probe_budget_does_not_include_the_independent_retained_wake_lead() {
        let now = Instant::now();
        let schedule = IcmpRealtimeScheduleV1::new_for_topology(
            CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1,
            0,
            1,
            WorkerFlowMode::SingleFlow,
            UtcPhaseAnchorV1::modeled(0, now),
            now,
        )
        .unwrap();
        let mut calibration = IcmpCalibrationV1::begin_at(schedule, now).unwrap();
        calibration.preparation_probes = 13_347;
        calibration.timed_probes = 13_340;
        // Recorded pre-service regression: the former formula quantized this
        // to 35 quanta, falsely rejecting the unchanged 32-quantum limit.
        calibration.maximum_preparation_ns = 146_625;
        calibration.maximum_wake_ns = 183_792;
        let settings = calibration.initial_settings().unwrap();
        assert_eq!(settings.preparation_ns(), 343_750);
        assert_eq!(settings.wake_ns(), 203_125);

        calibration.schedule.tuning_settings = super::IcmpTimingSettingsV1::new(16, 16).unwrap();
        let larger_wake_lead = calibration.initial_settings().unwrap();
        assert_eq!(larger_wake_lead.wake_ns(), 250_000);
        assert_eq!(larger_wake_lead.preparation_ns(), settings.preparation_ns());
        assert_eq!(calibration.schedule.evidence.assigned_slots, 0);
        assert!(!calibration.schedule.service_activated);
    }
}
