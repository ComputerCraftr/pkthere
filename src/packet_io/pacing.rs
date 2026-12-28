use crate::app_runtime::RuntimeWorkspaceCapacityV1;
use crate::atomic_core::AbsoluteDeadlineCoreV1;
use crate::atomic_core::{IcmpTimingFeedbackV1, IcmpTimingSettingsV1};
use crate::authority::IcmpRealtimeAuditEvidenceV1;
use crate::cli::WorkerFlowMode;
use crate::net::packet_transaction::client_loop::ClientSchedulingClockV1;
use pkthere_runtime_profile::SYNC_SUBMISSION_WINDOW_V1;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
mod timing_record;
pub(in crate::net::packet_transaction) use crate::net::managed_socket::IcmpTimingCaptureV1;
pub(crate) use timing_record::IcmpTimingSlotRecordV1;

mod contracts {
    use crate::atomic_core::AbsoluteDeadlineErrorV1;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) enum IcmpRealtimeScheduleErrorV1 {
        ClockBeforeEpoch,
        ClockRangeExhausted,
        DeadlineExhausted,
        InvalidWorker,
        InsufficientRuntimeParallelism,
        RateConfigurationImpossible,
        SlotAlreadyClaimed,
        SlotIdentityMismatch,
        StalePhaseGeneration,
        SubmissionBeforeDeadline,
        CalibrationProbeState,
        CalibrationNoTimedProbe,
        CalibrationUnrepresentable,
    }

    impl From<AbsoluteDeadlineErrorV1> for IcmpRealtimeScheduleErrorV1 {
        fn from(_: AbsoluteDeadlineErrorV1) -> Self {
            Self::DeadlineExhausted
        }
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    #[must_use]
    pub(crate) enum IcmpRealtimeTransmitDirectionV1 {
        ClientToUpstream,
    }

    /// Execution-domain identity emitted with observed deadline evidence. It does
    /// not authorize a rate or predict host capability.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    #[repr(u64)]
    #[must_use]
    pub(super) enum IcmpRealtimeExecutionDomainV1 {
        Unknown = 0,
        LinuxMusl = 1,
        LinuxGnu = 2,
        Macos = 3,
        WindowsMsvc = 4,
        Freebsd = 5,
    }
}
mod activation;
mod execution_domain;
pub(crate) use activation::IcmpUnstartedScheduleV1;
pub(in crate::net::packet_transaction) use activation::{IcmpCalibrationPollV1, IcmpCalibrationV1};
mod finality;
mod retained_slot;
mod slot_authorization;
pub(in crate::net::packet_transaction) use retained_slot::IcmpPacketStageBudgetV1;
mod stages {
    //! Bounded serving stages admitted before immutable ICMP slot guards.

    macro_rules! icmp_packet_stages {
        ($($stage:ident),+ $(,)?) => {
            #[derive(Clone, Copy, Debug, Eq, PartialEq)]
            #[repr(u8)]
            #[must_use]
            pub(crate) enum IcmpPacketStageV1 {
                $($stage),+
            }

            impl IcmpPacketStageV1 {
                #[cfg(all(test, loom))]
                pub(crate) const ALL: [Self; icmp_packet_stages!(@count $($stage),+)] = [
                    $(Self::$stage),+
                ];

                pub(super) const fn index(self) -> usize {
                    self as usize
                }
            }
        };
        (@count $($stage:ident),+) => {
            <[()]>::len(&[$(icmp_packet_stages!(@unit $stage)),+])
        };
        (@unit $stage:ident) => { () };
    }

    icmp_packet_stages!(
        PublicationObservation,
        ControlTransition,
        ReceiverPreparation,
        Receive,
        Parse,
        Admission,
        Dispatch,
    );
}

use execution_domain::IcmpExecutionIdentityV1;
use finality::{
    IcmpOwnerSlotAssignmentV1, current_execution_domain_v1, duration_ns, increment,
    validate_runtime_parallelism,
};
use slot_authorization::IcmpSlotAttemptSubmissionV1;
#[cfg(test)]
pub(crate) use slot_authorization::IcmpSlotSubmissionV1;
pub(crate) use slot_authorization::{
    AuthorizedIcmpSlotV1, DueIcmpSlotV1, EnteredIcmpSlotV1, IcmpSlotAuthorizationFailureV1,
};
pub(crate) use stages::IcmpPacketStageV1;

const NANOS_PER_SECOND: u64 = 1_000_000_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
struct IcmpRealtimeTransmitOwnerV1 {
    direction: IcmpRealtimeTransmitDirectionV1,
    worker_pair: u64,
    socket_worker_lane: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub(crate) struct IcmpRealtimeTimingProfileV1 {
    execution_domain: IcmpRealtimeExecutionDomainV1,
    execution_identity: IcmpExecutionIdentityV1,
    pub(crate) submission_jitter: Duration,
    pub(crate) slot_guard: Duration,
    /// Earliest point at which the next slot's complete retained send
    /// transaction may be built.  This is intentionally independent from the
    /// final userspace spin width. Adaptation may move it earlier, but always
    /// leaves at least half the stride for ordinary ingress/control work.
    prestage_margin: Duration,
    maximum_prestage_margin: Duration,
    hybrid_spin_margin: Duration,
    pub(crate) bounded_packet_stage: Duration,
    stage_bounds: [Duration; 7],
    pub(crate) phase_sample_period: Duration,
    pub(crate) phase_sample_budget: Duration,
    pub(crate) phase_correction_threshold: Duration,
}

impl IcmpRealtimeTimingProfileV1 {
    pub(crate) const fn current() -> Self {
        let execution_domain = current_execution_domain_v1();
        // Observed deadline evidence, rather than any individual wait syscall
        // or startup clock-sampling measurement, determines whether this
        // entry-to-send bound was met.
        let submission_jitter = SYNC_SUBMISSION_WINDOW_V1;
        Self {
            execution_domain,
            execution_identity: IcmpExecutionIdentityV1 {
                classified: 0,
                kernel: 0,
                architecture: 0,
                clock_backend: 0,
                cpu_affinity: 0,
                scheduler_policy: 0,
                virtualization: 0,
                ownership_topology: 0,
                wait_strategy: 0,
            },
            submission_jitter,
            // Startup checks the requested stride retains a real pre-guard
            // service interval; runtime misses are host-capability evidence.
            slot_guard: Duration::from_nanos(2_000),
            prestage_margin: Duration::ZERO,
            maximum_prestage_margin: Duration::ZERO,
            // Linux scheduling waits do not provide a microsecond wakeup
            // guarantee. Enter a bounded userspace phase before the slot
            // guard so ppoll cannot earn timing credit by oversleeping it.
            hybrid_spin_margin: if matches!(
                execution_domain,
                IcmpRealtimeExecutionDomainV1::LinuxMusl
            ) {
                Duration::from_micros(20)
            } else {
                Duration::ZERO
            },
            // A conservative scheduling allowance for the entire post-wait
            // receive/classification transaction, not a measured WCET claim.
            bounded_packet_stage: Duration::from_nanos(
                SYNC_SUBMISSION_WINDOW_V1
                    .as_secs()
                    .saturating_mul(500_000_000)
                    + (SYNC_SUBMISSION_WINDOW_V1.subsec_nanos() as u64 / 2),
            ),
            stage_bounds: [
                Duration::from_nanos(2_000),
                Duration::from_nanos(3_000),
                Duration::from_nanos(2_000),
                Duration::from_nanos(
                    SYNC_SUBMISSION_WINDOW_V1
                        .as_secs()
                        .saturating_mul(500_000_000)
                        + (SYNC_SUBMISSION_WINDOW_V1.subsec_nanos() as u64 / 2),
                ),
                Duration::from_nanos(3_000),
                Duration::from_nanos(3_000),
                Duration::from_nanos(3_000),
            ],
            phase_sample_period: Duration::from_secs(1),
            phase_sample_budget: Duration::from_nanos(5_000),
            phase_correction_threshold: Duration::from_millis(1),
        }
    }

    fn validate(mut self, pps: u32, workers: usize) -> Result<Self, IcmpRealtimeScheduleErrorV1> {
        if pps == 0
            || pps > pkthere_runtime_profile::CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1
            || workers == 0
            || u64::from(pps) > NANOS_PER_SECOND
        {
            return Err(IcmpRealtimeScheduleErrorV1::RateConfigurationImpossible);
        }
        self.execution_identity = IcmpExecutionIdentityV1::capture(workers);
        let minimum_owner_period = NANOS_PER_SECOND / u64::from(pps);
        if minimum_owner_period / 4 < duration_ns(self.submission_jitter)? {
            return Err(IcmpRealtimeScheduleErrorV1::RateConfigurationImpossible);
        }
        let owner_stride = u128::from(minimum_owner_period);
        let required = u128::from(duration_ns(self.slot_guard)?)
            + u128::from(duration_ns(self.submission_jitter)?);
        if owner_stride < required {
            return Err(IcmpRealtimeScheduleErrorV1::RateConfigurationImpossible);
        }
        let pre_guard_slack = owner_stride
            .checked_sub(u128::from(duration_ns(self.slot_guard)?))
            .ok_or(IcmpRealtimeScheduleErrorV1::RateConfigurationImpossible)?;
        let largest_bounded_stage = self
            .stage_bounds
            .into_iter()
            .max()
            .ok_or(IcmpRealtimeScheduleErrorV1::RateConfigurationImpossible)?;
        let required_pre_guard =
            duration_ns(largest_bounded_stage)?.max(duration_ns(self.phase_sample_budget)?);
        if pre_guard_slack <= u128::from(required_pre_guard) {
            return Err(IcmpRealtimeScheduleErrorV1::RateConfigurationImpossible);
        }
        let maximum_spin = pre_guard_slack - u128::from(required_pre_guard);
        // Reserve a quarter stride for preparation, independent of worker
        // count. The rest remains available to ingress/control service. A
        // fixed narrow horizon made low-rate progress depend on a late OS
        // readiness wake; reserving the entire stride instead starves ingress.
        // Keep low-rate authority retention bounded to the release period.
        let release_period = NANOS_PER_SECOND
            / u64::from(pkthere_runtime_profile::CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1);
        let prestage_slack = (owner_stride / 4).min(u128::from(release_period / 4));
        if prestage_slack <= u128::from(required_pre_guard) {
            return Err(IcmpRealtimeScheduleErrorV1::RateConfigurationImpossible);
        }
        self.prestage_margin = Duration::from_nanos(
            u64::try_from(prestage_slack)
                .map_err(|_| IcmpRealtimeScheduleErrorV1::RateConfigurationImpossible)?,
        );
        self.maximum_prestage_margin = self.prestage_margin * 2;
        // Keep the final userspace phase bounded.  Native execution-domain
        // evidence, rather than this choice of mechanism, decides whether the
        // candidate satisfies the submission window.
        let effective_spin = maximum_spin.min(u128::from(3_000_u64));
        self.hybrid_spin_margin = Duration::from_nanos(
            u64::try_from(effective_spin)
                .map_err(|_| IcmpRealtimeScheduleErrorV1::RateConfigurationImpossible)?,
        );
        self.execution_identity.wait_strategy = execution_domain::bind_wait_strategy_parameters_v1(
            self.execution_identity.wait_strategy,
            self.prestage_margin,
            self.hybrid_spin_margin,
            self.slot_guard,
            self.bounded_packet_stage,
        );
        Ok(self)
    }

    const fn stage_bound(self, stage: IcmpPacketStageV1) -> Duration {
        self.stage_bounds[stage.index()]
    }
}

/// A bracketed mapping from UTC phase to monotonic execution time.
#[derive(Clone, Copy, Debug)]
#[must_use]
pub(crate) struct UtcPhaseAnchorV1 {
    generation: u64,
    utc_nanos: u64,
    monotonic: Instant,
    uncertainty: Duration,
}

impl UtcPhaseAnchorV1 {
    pub(crate) fn capture() -> Result<Self, IcmpRealtimeScheduleErrorV1> {
        let before = Instant::now();
        let utc = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| IcmpRealtimeScheduleErrorV1::ClockBeforeEpoch)?;
        let after = Instant::now();
        let span = after
            .checked_duration_since(before)
            .ok_or(IcmpRealtimeScheduleErrorV1::ClockRangeExhausted)?;
        let half = span / 2;
        let monotonic = before
            .checked_add(half)
            .ok_or(IcmpRealtimeScheduleErrorV1::ClockRangeExhausted)?;
        Ok(Self {
            generation: 1,
            utc_nanos: duration_ns(utc)?,
            monotonic,
            uncertainty: span - half,
        })
    }

    #[cfg(test)]
    pub(crate) const fn modeled(utc_nanos: u64, monotonic: Instant) -> Self {
        Self::modeled_generation(1, utc_nanos, monotonic)
    }

    #[cfg(test)]
    pub(crate) const fn modeled_generation(
        generation: u64,
        utc_nanos: u64,
        monotonic: Instant,
    ) -> Self {
        Self {
            generation,
            utc_nanos,
            monotonic,
            uncertainty: Duration::ZERO,
        }
    }

    #[cfg(test)]
    pub(crate) const fn generation(self) -> u64 {
        self.generation
    }

    #[cfg(test)]
    pub(crate) const fn uncertainty(self) -> Duration {
        self.uncertainty
    }

    pub(crate) fn utc_at(self, monotonic: Instant) -> Result<u64, IcmpRealtimeScheduleErrorV1> {
        if monotonic >= self.monotonic {
            self.utc_nanos
                .checked_add(duration_ns(monotonic.duration_since(self.monotonic))?)
                .ok_or(IcmpRealtimeScheduleErrorV1::ClockRangeExhausted)
        } else {
            self.utc_nanos
                .checked_sub(duration_ns(self.monotonic.duration_since(monotonic))?)
                .ok_or(IcmpRealtimeScheduleErrorV1::ClockRangeExhausted)
        }
    }

    pub(crate) fn monotonic_at(
        self,
        utc_nanos: u64,
    ) -> Result<Instant, IcmpRealtimeScheduleErrorV1> {
        if utc_nanos >= self.utc_nanos {
            self.monotonic
                .checked_add(Duration::from_nanos(utc_nanos - self.utc_nanos))
                .ok_or(IcmpRealtimeScheduleErrorV1::ClockRangeExhausted)
        } else {
            self.monotonic
                .checked_sub(Duration::from_nanos(self.utc_nanos - utc_nanos))
                .ok_or(IcmpRealtimeScheduleErrorV1::ClockRangeExhausted)
        }
    }
}

/// A sealed future UTC-to-monotonic mapping. Applying it never changes the
/// identity or deadline mapping of an already armed slot.
#[must_use]
pub(crate) struct UtcPhaseRebaseV1 {
    anchor: UtcPhaseAnchorV1,
}

impl UtcPhaseRebaseV1 {
    pub(crate) fn capture_after(generation: u64) -> Result<Self, IcmpRealtimeScheduleErrorV1> {
        let mut anchor = UtcPhaseAnchorV1::capture()?;
        anchor.generation = generation
            .checked_add(1)
            .ok_or(IcmpRealtimeScheduleErrorV1::StalePhaseGeneration)?;
        Ok(Self { anchor })
    }

    #[cfg(test)]
    pub(crate) const fn modeled(generation: u64, utc_nanos: u64, monotonic: Instant) -> Self {
        Self {
            anchor: UtcPhaseAnchorV1::modeled_generation(generation, utc_nanos, monotonic),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use = "an ICMP slot poll result must drive waiting, service, or missed-slot accounting"]
pub(crate) enum IcmpSlotPollV1 {
    BeforeGuard { wait: Duration },
    Guard { deadline: Instant },
    Due,
    Missed { slot: u64 },
}

/// Per-worker client-to-upstream ICMP transmit authority. Its production owner
/// seals the direction; the retained worker index must match the socket-I/O lane
/// before backend authorization.
#[must_use]
pub(crate) struct IcmpRealtimeScheduleV1 {
    scheduling_clock: ClientSchedulingClockV1,
    timeline: AbsoluteDeadlineCoreV1,
    anchor: UtcPhaseAnchorV1,
    profile: IcmpRealtimeTimingProfileV1,
    worker_count: u64,
    assignment: IcmpOwnerSlotAssignmentV1,
    owner: IcmpRealtimeTransmitOwnerV1,
    claimed: bool,
    pending_rebase: Option<UtcPhaseAnchorV1>,
    next_phase_sample: Instant,
    evidence: IcmpRealtimeAuditEvidenceV1,
    incomplete: bool,
    fatal_poll_failure: bool,
    service_activated: bool,
    timing_feedback: IcmpTimingFeedbackV1,
    tuning_generation: u64,
    tuning_settings: IcmpTimingSettingsV1,
    wake_margin: Duration,
    retained_preparation: Option<(u64, Instant)>,
    timing_capture: IcmpTimingCaptureV1,
    receive_overruns: timing_record::ReceiveOverrunCaptureV1,
}

pub(crate) struct IcmpRealtimeScheduleBootstrapV1 {
    schedules: Box<[Option<IcmpUnstartedScheduleV1>]>,
}

impl IcmpRealtimeScheduleBootstrapV1 {
    fn new_inner(
        pps: u32,
        worker_capacity: RuntimeWorkspaceCapacityV1,
        flow_mode: WorkerFlowMode,
    ) -> Result<Self, IcmpRealtimeScheduleErrorV1> {
        let workers = worker_capacity.get();
        let available = std::thread::available_parallelism()
            .map_err(|_| IcmpRealtimeScheduleErrorV1::InsufficientRuntimeParallelism)?
            .get();
        validate_runtime_parallelism(workers, available)?;
        let anchor = UtcPhaseAnchorV1::capture()?;
        let now = Instant::now();
        let mut schedules = Vec::with_capacity(workers);
        for worker in 0..workers {
            schedules.push(Some(IcmpUnstartedScheduleV1::from_bootstrap(
                IcmpRealtimeScheduleV1::new_for_topology(
                    pps, worker, workers, flow_mode, anchor, now,
                )?,
            )));
        }
        Ok(Self {
            schedules: schedules.into_boxed_slice(),
        })
    }

    pub(crate) fn from_workspace(
        pps: u32,
        workers: RuntimeWorkspaceCapacityV1,
        flow_mode: WorkerFlowMode,
    ) -> Result<Self, IcmpRealtimeScheduleErrorV1> {
        Self::new_inner(pps, workers, flow_mode)
    }

    pub(crate) fn take_worker(
        &mut self,
        worker: usize,
    ) -> Result<IcmpUnstartedScheduleV1, IcmpRealtimeScheduleErrorV1> {
        self.schedules
            .get_mut(worker)
            .and_then(Option::take)
            .ok_or(IcmpRealtimeScheduleErrorV1::InvalidWorker)
    }
}

impl IcmpRealtimeScheduleV1 {
    fn new_for_topology(
        pps: u32,
        worker: usize,
        worker_count: usize,
        flow_mode: WorkerFlowMode,
        anchor: UtcPhaseAnchorV1,
        now: Instant,
    ) -> Result<Self, IcmpRealtimeScheduleErrorV1> {
        let mut profile = IcmpRealtimeTimingProfileV1::current().validate(pps, worker_count)?;
        if worker >= worker_count {
            return Err(IcmpRealtimeScheduleErrorV1::InvalidWorker);
        }
        let mut timeline = AbsoluteDeadlineCoreV1::new(0, NANOS_PER_SECOND, u64::from(pps), 0)?;
        let first_owner_slot = timeline.skip_past(anchor.utc_at(now)?)?;
        let workers =
            u64::try_from(worker_count).map_err(|_| IcmpRealtimeScheduleErrorV1::InvalidWorker)?;
        let worker =
            u64::try_from(worker).map_err(|_| IcmpRealtimeScheduleErrorV1::InvalidWorker)?;
        let assignment = IcmpOwnerSlotAssignmentV1::new(flow_mode, worker, workers);
        profile.execution_identity = profile
            .execution_identity
            .with_owner_stride(assignment.stride());
        let socket_worker_lane = usize::try_from(worker)
            .ok()
            .and_then(|worker_pair| worker_pair.checked_mul(2))
            .ok_or(IcmpRealtimeScheduleErrorV1::InvalidWorker)?;
        timeline.seek_to(assignment.at_or_after(first_owner_slot)?)?;
        Ok(Self {
            scheduling_clock: ClientSchedulingClockV1::default(),
            timeline,
            anchor,
            profile,
            worker_count: workers,
            assignment,
            owner: IcmpRealtimeTransmitOwnerV1 {
                direction: IcmpRealtimeTransmitDirectionV1::ClientToUpstream,
                worker_pair: worker,
                socket_worker_lane,
            },
            claimed: false,
            pending_rebase: None,
            next_phase_sample: now
                .checked_add(profile.phase_sample_period)
                .ok_or(IcmpRealtimeScheduleErrorV1::ClockRangeExhausted)?,
            evidence: IcmpRealtimeAuditEvidenceV1 {
                execution_domain_identity: profile.execution_domain as u64,
                execution_domain_classified: profile.execution_identity.classified,
                kernel_identity: profile.execution_identity.kernel,
                architecture_identity: profile.execution_identity.architecture,
                clock_backend_identity: profile.execution_identity.clock_backend,
                cpu_affinity_identity: profile.execution_identity.cpu_affinity,
                scheduler_policy_identity: profile.execution_identity.scheduler_policy,
                virtualization_identity: profile.execution_identity.virtualization,
                ownership_topology_identity: profile.execution_identity.ownership_topology,
                wait_strategy_identity: profile.execution_identity.wait_strategy,
                configured_pps: u64::from(pps),
                worker_count: workers,
                submission_jitter_ns: duration_ns(profile.submission_jitter)?,
                slot_guard_ns: duration_ns(profile.slot_guard)?,
                bounded_packet_stage_ns: duration_ns(profile.bounded_packet_stage)?,
                ..Default::default()
            },
            incomplete: false,
            fatal_poll_failure: false,
            service_activated: false,
            timing_feedback: IcmpTimingFeedbackV1::new(IcmpTimingSettingsV1::INITIAL),
            tuning_generation: 0,
            tuning_settings: IcmpTimingSettingsV1::INITIAL,
            wake_margin: Duration::from_nanos(IcmpTimingSettingsV1::INITIAL.wake_ns()),
            retained_preparation: None,
            timing_capture: IcmpTimingCaptureV1::default(),
            receive_overruns: timing_record::ReceiveOverrunCaptureV1::default(),
        })
    }

    /// Rebinds bootstrap metadata to the actual forwarding thread. CPU
    /// affinity and scheduler policy are thread properties and therefore may
    /// not be certified from the bootstrap thread that constructed the plan.
    pub(crate) fn bind_current_worker_execution_domain(&mut self) {
        let mut identity = IcmpExecutionIdentityV1::capture(
            usize::try_from(self.worker_count).unwrap_or(usize::MAX),
        )
        .with_owner_stride(self.assignment.stride());
        identity.wait_strategy = execution_domain::bind_wait_strategy_parameters_v1(
            identity.wait_strategy,
            self.profile.prestage_margin,
            self.profile.hybrid_spin_margin,
            self.profile.slot_guard,
            self.profile.bounded_packet_stage,
        );
        self.profile.execution_identity = identity;
        self.evidence.execution_domain_classified = identity.classified;
        self.evidence.kernel_identity = identity.kernel;
        self.evidence.architecture_identity = identity.architecture;
        self.evidence.clock_backend_identity = identity.clock_backend;
        self.evidence.cpu_affinity_identity = identity.cpu_affinity;
        self.evidence.scheduler_policy_identity = identity.scheduler_policy;
        self.evidence.virtualization_identity = identity.virtualization;
        self.evidence.ownership_topology_identity = identity.ownership_topology;
        self.evidence.wait_strategy_identity = identity.wait_strategy;
    }

    /// Samples UTC only when an independently budgeted phase check cannot
    /// overlap the armed slot guard. Corrections are queued for the next slot.
    pub(crate) fn observe_clock_correction(
        &mut self,
        now: Instant,
    ) -> Result<(), IcmpRealtimeScheduleErrorV1> {
        if now < self.next_phase_sample {
            return Ok(());
        }
        let safe_to_sample = match self.poll(now)? {
            IcmpSlotPollV1::BeforeGuard { wait } => wait > self.profile.phase_sample_budget,
            IcmpSlotPollV1::Guard { .. } | IcmpSlotPollV1::Due | IcmpSlotPollV1::Missed { .. } => {
                false
            }
        };
        if !safe_to_sample {
            return Ok(());
        }
        let generation = self
            .pending_rebase
            .map_or(self.anchor.generation, |anchor| anchor.generation);
        let rebase = UtcPhaseRebaseV1::capture_after(generation)?;
        let projected_utc = self.anchor.utc_at(rebase.anchor.monotonic)?;
        let drift = projected_utc.abs_diff(rebase.anchor.utc_nanos);
        let tolerated = duration_ns(self.profile.phase_correction_threshold)?
            .checked_add(duration_ns(self.anchor.uncertainty)?)
            .and_then(|value| {
                duration_ns(rebase.anchor.uncertainty)
                    .ok()
                    .and_then(|uncertainty| value.checked_add(uncertainty))
            })
            .ok_or(IcmpRealtimeScheduleErrorV1::ClockRangeExhausted)?;
        if drift > tolerated {
            self.publish_phase_rebase(rebase)?;
        }
        self.advance_phase_sample_deadline(now)
    }

    pub(crate) fn publish_phase_rebase(
        &mut self,
        rebase: UtcPhaseRebaseV1,
    ) -> Result<(), IcmpRealtimeScheduleErrorV1> {
        if self.service_activated {
            return Err(IcmpRealtimeScheduleErrorV1::StalePhaseGeneration);
        }
        let minimum_generation = self
            .pending_rebase
            .map_or(self.anchor.generation, |anchor| anchor.generation);
        if rebase.anchor.generation <= minimum_generation {
            return Err(IcmpRealtimeScheduleErrorV1::StalePhaseGeneration);
        }
        // Only the pre-service calibration owner may adopt clock corrections.
        // Activated deadlines are immutable, including between live slots.
        self.pending_rebase = Some(rebase.anchor);
        Ok(())
    }

    pub(crate) fn poll(
        &mut self,
        now: Instant,
    ) -> Result<IcmpSlotPollV1, IcmpRealtimeScheduleErrorV1> {
        if self.fatal_poll_failure {
            return Err(IcmpRealtimeScheduleErrorV1::SlotIdentityMismatch);
        }
        match self.poll_inner(now) {
            Ok(poll) => Ok(poll),
            Err(error) => {
                self.incomplete = true;
                self.fatal_poll_failure = true;
                Err(error)
            }
        }
    }

    fn poll_inner(&self, now: Instant) -> Result<IcmpSlotPollV1, IcmpRealtimeScheduleErrorV1> {
        let slot = self.timeline.next_index();
        let deadline_utc = self.timeline.next_deadline()?;
        let window_end_utc = self.window_end_utc(slot)?;
        let now_utc = self.anchor.utc_at(now)?;
        if now_utc > window_end_utc {
            return Ok(IcmpSlotPollV1::Missed { slot });
        }
        let deadline = self.anchor.monotonic_at(deadline_utc)?;
        let guard_start = deadline
            .checked_sub(self.profile.slot_guard)
            .unwrap_or(deadline);
        if now < guard_start {
            return Ok(IcmpSlotPollV1::BeforeGuard {
                wait: guard_start.duration_since(now),
            });
        }
        if now < deadline {
            return Ok(IcmpSlotPollV1::Guard { deadline });
        }
        Ok(IcmpSlotPollV1::Due)
    }

    /// Moves the exact schedule authority into the due-slot transaction.
    /// Production terminal operations therefore cannot be paired with another
    /// schedule by reference, value, or interior-mutability handle.
    #[cfg(any(test, feature = "authority-audit"))]
    #[cfg(any(test, loom))]
    pub(crate) fn claim_due_owned<'schedule>(
        self,
        now: Instant,
        return_slot: &'schedule mut Option<IcmpRealtimeScheduleV1>,
    ) -> Result<DueIcmpSlotV1<'schedule>, IcmpRealtimeScheduleErrorV1> {
        self.claim_due_owned_or_restore(now, return_slot)
    }

    pub(crate) fn claim_due_owned_or_restore<'schedule>(
        mut self,
        now: Instant,
        return_slot: &'schedule mut Option<IcmpRealtimeScheduleV1>,
    ) -> Result<DueIcmpSlotV1<'schedule>, IcmpRealtimeScheduleErrorV1> {
        macro_rules! reject {
            ($error:expr, $fatal:expr) => {{
                let error = $error;
                if $fatal {
                    self.incomplete = true;
                    self.fatal_poll_failure = true;
                }
                if return_slot.replace(self).is_some() {
                    crate::runtime_support::fatal_invariant_or_shutdown_static(
                        "due claim restored a duplicate schedule owner",
                    );
                }
                return Err(error);
            }};
        }
        if self.claimed {
            reject!(IcmpRealtimeScheduleErrorV1::SlotAlreadyClaimed, true);
        }
        if !self.service_activated {
            reject!(IcmpRealtimeScheduleErrorV1::SlotIdentityMismatch, true);
        }
        let poll = match self.poll(now) {
            Ok(poll) => poll,
            Err(error) => reject!(error, true),
        };
        match poll {
            IcmpSlotPollV1::BeforeGuard { wait } if wait <= self.profile.prestage_margin => {}
            IcmpSlotPollV1::Guard { .. } | IcmpSlotPollV1::Due => {}
            IcmpSlotPollV1::BeforeGuard { .. } | IcmpSlotPollV1::Missed { .. } => {
                reject!(IcmpRealtimeScheduleErrorV1::SlotIdentityMismatch, false);
            }
        }
        let slot = self.timeline.next_index();
        let deadline_utc = match self.timeline.next_deadline() {
            Ok(deadline) => deadline,
            Err(error) => reject!(error.into(), true),
        };
        let deadline = match self.anchor.monotonic_at(deadline_utc) {
            Ok(deadline) => deadline,
            Err(error) => reject!(error, true),
        };
        let guard_start = deadline
            .checked_sub(self.profile.slot_guard)
            .unwrap_or(deadline);
        let window_end_utc = match self.window_end_utc(slot) {
            Ok(window_end) => window_end,
            Err(error) => reject!(error, true),
        };
        let window_end = match self.anchor.monotonic_at(window_end_utc) {
            Ok(window_end) => window_end,
            Err(error) => reject!(error, true),
        };
        if let Err(error) = increment(&mut self.evidence.assigned_slots) {
            reject!(error, true);
        }
        self.claimed = true;
        Ok(DueIcmpSlotV1 {
            schedule: std::mem::ManuallyDrop::new(Some(self)),
            return_slot: Some(return_slot),
            slot,
            guard_start,
            deadline,
            window_end,
            submission: IcmpSlotAttemptSubmissionV1::Pending,
        })
    }

    pub(crate) fn permits_packet_stage(
        &mut self,
        stage: IcmpPacketStageV1,
        now: Instant,
    ) -> Result<bool, IcmpRealtimeScheduleErrorV1> {
        match self.poll(now)? {
            IcmpSlotPollV1::BeforeGuard { wait } => Ok(wait > self.profile.stage_bound(stage)),
            IcmpSlotPollV1::Guard { .. } | IcmpSlotPollV1::Due | IcmpSlotPollV1::Missed { .. } => {
                Ok(false)
            }
        }
    }

    #[cfg(test)]
    pub(crate) const fn fatal_poll_failure(&self) -> bool {
        self.fatal_poll_failure
    }

    #[cfg(test)]
    pub(crate) const fn incomplete(&self) -> bool {
        self.incomplete
    }

    #[cfg(test)]
    pub(crate) const fn worker(&self) -> u64 {
        self.owner.worker_pair
    }

    #[cfg(test)]
    pub(crate) const fn claimed_for_test(&self) -> bool {
        self.claimed
    }

    pub(crate) const fn socket_worker_lane(&self) -> usize {
        self.owner.socket_worker_lane
    }

    pub(crate) const fn transmit_direction(&self) -> IcmpRealtimeTransmitDirectionV1 {
        self.owner.direction
    }

    #[cfg(test)]
    pub(crate) const fn phase_generation(&self) -> u64 {
        self.anchor.generation()
    }

    #[cfg(test)]
    pub(crate) const fn audit_evidence(&self) -> IcmpRealtimeAuditEvidenceV1 {
        self.evidence
    }

    fn window_end_utc(&self, slot: u64) -> Result<u64, IcmpRealtimeScheduleErrorV1> {
        let deadline = self.timeline.deadline(slot)?;
        deadline
            .checked_add(duration_ns(self.profile.submission_jitter)?)
            .ok_or(IcmpRealtimeScheduleErrorV1::DeadlineExhausted)
    }

    fn seek_next_assigned_after(
        &mut self,
        now_utc: u64,
    ) -> Result<(), IcmpRealtimeScheduleErrorV1> {
        let first_owner_slot = self.timeline.skip_past(now_utc)?;
        self.timeline
            .seek_to(self.assignment.at_or_after(first_owner_slot)?)?;
        self.claimed = false;
        Ok(())
    }

    fn activate_pending_rebase(&mut self, now: Instant) -> Result<(), IcmpRealtimeScheduleErrorV1> {
        if self.service_activated && self.pending_rebase.is_some() {
            return Err(IcmpRealtimeScheduleErrorV1::StalePhaseGeneration);
        }
        let Some(anchor) = self.pending_rebase.take() else {
            return Ok(());
        };
        self.anchor = anchor;
        let before = self.timeline.next_index();
        let now_utc = self.anchor.utc_at(now)?;
        self.seek_next_assigned_after(now_utc)?;
        if self.service_activated && self.timeline.next_index() > before {
            self.incomplete = true;
        }
        Ok(())
    }

    fn advance_phase_sample_deadline(
        &mut self,
        now: Instant,
    ) -> Result<(), IcmpRealtimeScheduleErrorV1> {
        let late = now
            .checked_duration_since(self.next_phase_sample)
            .ok_or(IcmpRealtimeScheduleErrorV1::ClockRangeExhausted)?;
        let period_ns = self.profile.phase_sample_period.as_nanos();
        let periods = late
            .as_nanos()
            .checked_div(period_ns)
            .and_then(|value| value.checked_add(1))
            .ok_or(IcmpRealtimeScheduleErrorV1::ClockRangeExhausted)?;
        let periods =
            u32::try_from(periods).map_err(|_| IcmpRealtimeScheduleErrorV1::ClockRangeExhausted)?;
        let advance = self
            .profile
            .phase_sample_period
            .checked_mul(periods)
            .ok_or(IcmpRealtimeScheduleErrorV1::ClockRangeExhausted)?;
        self.next_phase_sample = self
            .next_phase_sample
            .checked_add(advance)
            .ok_or(IcmpRealtimeScheduleErrorV1::ClockRangeExhausted)?;
        Ok(())
    }
}

#[cfg(test)]
pub(crate) fn with_forced_realtime_poll_failure(
    mut schedule: IcmpRealtimeScheduleV1,
) -> IcmpRealtimeScheduleV1 {
    schedule.fatal_poll_failure = true;
    schedule
}

#[cfg(test)]
pub(crate) fn with_exhausted_assigned_slot_evidence(
    mut schedule: IcmpRealtimeScheduleV1,
) -> IcmpRealtimeScheduleV1 {
    schedule.evidence.assigned_slots = u64::MAX;
    schedule
}

#[cfg(test)]
pub(crate) use finality::with_exhausted_preparation_miss_evidence;

#[cfg(all(test, not(loom), not(miri)))]
mod causal_terminal_tests;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod pacing_loom;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod work_budget_tests;
use contracts::IcmpRealtimeExecutionDomainV1;
pub(crate) use contracts::{IcmpRealtimeScheduleErrorV1, IcmpRealtimeTransmitDirectionV1};
