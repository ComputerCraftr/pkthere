use super::{IcmpRealtimeScheduleErrorV1, IcmpRealtimeScheduleV1, IcmpRealtimeTransmitDirectionV1};
use crate::atomic_core::MonotonicClockV1;
use crate::atomic_core::SystemMonotonicClockV1;
use crate::authority::SealedConsumingTransactionV1;
use crate::authority::assert_sealed_consuming_transaction_v1;
#[cfg(not(test))]
use crate::authority::control_send_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(test)]
use crate::net::packet_transaction::pacing::finality::record_slot_abandonment_for_test;
use crate::net::packet_transaction::pacing::finality::{duration_ns, increment};
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use std::time::{Duration, Instant};

#[cfg(test)]
struct ModeledAuthorizationClockV1(Instant);

#[cfg(test)]
impl MonotonicClockV1 for ModeledAuthorizationClockV1 {
    type Instant = Instant;
    type Duration = Duration;
    fn sample(&self) -> Instant {
        self.0
    }
    fn checked_add(&self, at: Instant, duration: Duration) -> Option<Instant> {
        at.checked_add(duration)
    }
}

#[must_use = "a claimed ICMP slot must record its syscall submission or fail closed"]
pub(crate) struct DueIcmpSlotV1<'schedule> {
    pub(super) schedule: std::mem::ManuallyDrop<Option<IcmpRealtimeScheduleV1>>,
    pub(super) return_slot: Option<&'schedule mut Option<IcmpRealtimeScheduleV1>>,
    pub(super) slot: u64,
    pub(super) guard_start: Instant,
    pub(super) deadline: Instant,
    pub(super) window_end: Instant,
    pub(super) submission: IcmpSlotAttemptSubmissionV1,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use = "slot submission evidence must terminalize its exact schedule"]
pub(super) enum IcmpSlotAttemptSubmissionV1 {
    Pending,
    Authorized(Instant),
    WindowExpired(Instant),
    PreparationFailed(Instant),
    PreparationCancelled(Instant),
    UnservicedGuard(Instant),
}

#[must_use = "sealed slot-terminal cause must be applied to its exact owned schedule"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
struct IcmpSlotTerminalCausalEvidenceV1 {
    slot: u64,
    deadline: Instant,
    submission: IcmpSlotAttemptSubmissionV1,
}

/// Sealed evidence minted immediately before a socket syscall. Its timestamp
/// cannot be supplied by a caller and is tied to the one claimed realtime
/// slot that authorized the attempt. V1 records entry into the platform send
/// operation inside the slot window; it makes no claim about later
/// kernel-queue or physical NIC transmission time.
#[must_use = "syscall authorization evidence must gate exactly one platform send decision"]
pub(crate) struct AuthorizedIcmpSlotV1<'schedule> {
    due: std::mem::ManuallyDrop<Option<DueIcmpSlotV1<'schedule>>>,
}

/// Backend-entry permission minted from the clock internally after every
/// fallible preparation step and immediately before the platform send call.
#[must_use = "backend-entry permission must publish its exact slot terminal"]
pub(crate) struct EnteredIcmpSlotV1<'schedule> {
    due: std::mem::ManuallyDrop<Option<DueIcmpSlotV1<'schedule>>>,
    entered_at: Instant,
}

impl SealedConsumingTransactionV1 for DueIcmpSlotV1<'_> {}
impl SealedConsumingTransactionV1 for AuthorizedIcmpSlotV1<'_> {}
impl SealedConsumingTransactionV1 for EnteredIcmpSlotV1<'_> {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum IcmpSlotAuthorizationFailureV1 {
    PreparationGuardClosed {
        attempted_at: Instant,
        submission: IcmpSlotSubmissionV1,
    },
    WindowExpired {
        attempted_at: Instant,
        submission: IcmpSlotSubmissionV1,
    },
    Invariant(IcmpRealtimeScheduleErrorV1),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
/// Evidence covers entry into the platform send operation inside the absolute
/// slot window. It does not claim physical NIC transmission time; a platform
/// scheduled-transmit facility would require its own observed deadline evidence.
#[must_use = "ICMP slot terminal evidence must be recorded in realtime audit state"]
pub(crate) enum IcmpSlotSubmissionV1 {
    OnTime { slot: u64, lateness: Duration },
    LateNotSubmitted { slot: u64, lateness: Duration },
    NotSubmitted { slot: u64 },
}

impl<'schedule> DueIcmpSlotV1<'schedule> {
    pub(crate) fn assigned_socket_worker_lane(&self) -> Option<usize> {
        self.schedule
            .as_ref()
            .map(|schedule| schedule.owner.socket_worker_lane)
    }

    pub(crate) fn assigned_direction(&self) -> Option<IcmpRealtimeTransmitDirectionV1> {
        self.schedule
            .as_ref()
            .map(|schedule| schedule.owner.direction)
    }

    #[cfg(test)]
    pub(crate) fn preparation_window_expired(&self, now: Instant) -> bool {
        now > self.window_end
    }

    #[cfg(test)]
    pub(crate) fn modeled_preparation_completion(&self) -> Instant {
        self.guard_start
            .checked_sub(Duration::from_nanos(1))
            .unwrap_or(self.guard_start)
    }

    /// Mint the only evidence that permits a realtime socket syscall. This is
    /// deliberately called at the syscall boundary after framing and protocol
    /// ownership are complete. A closed window permanently rejects the slot.
    pub(crate) fn authorize_syscall(
        self,
    ) -> Result<AuthorizedIcmpSlotV1<'schedule>, IcmpSlotAuthorizationFailureV1> {
        assert_sealed_consuming_transaction_v1::<Self>();
        let preparation_completed_at = self
            .schedule
            .as_ref()
            .and_then(|schedule| schedule.retained_preparation)
            .filter(|(slot, _)| *slot == self.slot)
            .map_or_else(Instant::now, |(_, completed)| completed);
        let deadline = self.deadline;
        let authorization =
            self.authorize_preparation(preparation_completed_at, &SystemMonotonicClockV1)?;
        let mut now = Instant::now();
        while now < deadline {
            std::hint::spin_loop();
            now = Instant::now();
        }
        Ok(authorization)
    }

    #[cfg(test)]
    pub(in crate::net::packet_transaction) fn authorize_syscall_at(
        self,
        preparation_completed_at: Instant,
    ) -> Result<AuthorizedIcmpSlotV1<'schedule>, IcmpSlotAuthorizationFailureV1> {
        self.authorize_preparation(
            preparation_completed_at,
            &ModeledAuthorizationClockV1(preparation_completed_at),
        )
    }

    #[cfg(test)]
    pub(in crate::net::packet_transaction) fn authorize_preparation_with_clock_for_test(
        self,
        preparation_completed_at: Instant,
        clock: &impl MonotonicClockV1<Instant = Instant, Duration = Duration>,
    ) -> Result<AuthorizedIcmpSlotV1<'schedule>, IcmpSlotAuthorizationFailureV1> {
        self.authorize_preparation(preparation_completed_at, clock)
    }

    fn authorize_preparation(
        mut self,
        preparation_completed_at: Instant,
        clock: &impl MonotonicClockV1<Instant = Instant, Duration = Duration>,
    ) -> Result<AuthorizedIcmpSlotV1<'schedule>, IcmpSlotAuthorizationFailureV1> {
        if preparation_completed_at < self.guard_start {
            Ok(AuthorizedIcmpSlotV1 {
                due: std::mem::ManuallyDrop::new(Some(self)),
            })
        } else {
            // Completion time proves readiness failed, but this consuming
            // rejection occurs after any reached revalidation stages. Its
            // terminal timestamp must come from this transaction, not the
            // earlier preparation observation.
            let rejected_at = clock.sample();
            self.submission = IcmpSlotAttemptSubmissionV1::PreparationFailed(rejected_at);
            let submission = self
                .complete()
                .map_err(IcmpSlotAuthorizationFailureV1::Invariant)?;
            Err(IcmpSlotAuthorizationFailureV1::PreparationGuardClosed {
                attempted_at: rejected_at,
                submission,
            })
        }
    }

    pub(crate) fn complete_backend_preparation_rejected(
        mut self,
    ) -> Result<IcmpSlotSubmissionV1, IcmpRealtimeScheduleErrorV1> {
        self.submission = IcmpSlotAttemptSubmissionV1::PreparationFailed(Instant::now());
        self.complete()
    }

    /// The guard continuation owns no prepared send. Derive its cause from
    /// this exact slot's retained/preparation state, never a caller's reason.
    pub(in crate::net::packet_transaction) fn complete_guard_without_prepared_send(
        self,
    ) -> Result<IcmpSlotSubmissionV1, IcmpRealtimeScheduleErrorV1> {
        self.complete_guard_without_prepared_send_with_clock(&SystemMonotonicClockV1)
    }

    #[cfg(test)]
    pub(super) fn complete_guard_without_prepared_send_for_test(
        self,
        clock: &impl MonotonicClockV1<Instant = Instant, Duration = Duration>,
    ) -> Result<IcmpSlotSubmissionV1, IcmpRealtimeScheduleErrorV1> {
        self.complete_guard_without_prepared_send_with_clock(clock)
    }

    fn complete_guard_without_prepared_send_with_clock(
        mut self,
        clock: &impl MonotonicClockV1<Instant = Instant, Duration = Duration>,
    ) -> Result<IcmpSlotSubmissionV1, IcmpRealtimeScheduleErrorV1> {
        let observed = clock.sample();
        self.submission = match self.schedule.as_ref() {
            Some(schedule)
                if observed >= self.guard_start
                    && schedule.retained_preparation.is_none()
                    && self.submission == IcmpSlotAttemptSubmissionV1::Pending =>
            {
                if schedule.timing_capture.preparation_was_attempted() {
                    IcmpSlotAttemptSubmissionV1::PreparationFailed(observed)
                } else {
                    IcmpSlotAttemptSubmissionV1::UnservicedGuard(observed)
                }
            }
            // The normal terminal restores the exact schedule as fatal rather
            // than abandoning its ownership on a malformed continuation.
            _ => IcmpSlotAttemptSubmissionV1::Pending,
        };
        self.complete()
    }

    pub(super) fn complete(mut self) -> Result<IcmpSlotSubmissionV1, IcmpRealtimeScheduleErrorV1> {
        let terminal_cause = IcmpSlotTerminalCausalEvidenceV1 {
            slot: self.slot,
            deadline: self.deadline,
            submission: self.submission,
        };
        let return_slot = self
            .return_slot
            .take()
            .ok_or(IcmpRealtimeScheduleErrorV1::SlotIdentityMismatch)?;
        if return_slot.is_some() {
            return Err(IcmpRealtimeScheduleErrorV1::SlotIdentityMismatch);
        }
        let mut schedule = self
            .schedule
            .take()
            .ok_or(IcmpRealtimeScheduleErrorV1::SlotIdentityMismatch)?;
        let result = schedule.complete_attempt_inner(terminal_cause);
        if result.is_err() {
            schedule.incomplete = true;
            schedule.fatal_poll_failure = true;
        }
        if return_slot.replace(schedule).is_some() {
            fatal_invariant_or_shutdown_static(
                "due completion observed a duplicate return schedule after empty-slot preflight",
            );
        }
        result
    }
}

// The causal values are consumed only inside the slot transaction's module.
// No scalar/enum/timestamp decomposition is exposed to its callers.
impl IcmpRealtimeScheduleV1 {
    pub(super) fn cancel_retained_with_clock(
        mut self,
        clock: &impl MonotonicClockV1<Instant = Instant, Duration = Duration>,
    ) -> Self {
        let observed = clock.sample();
        if !self.fatal_poll_failure {
            match self.poll(observed) {
                Ok(super::IcmpSlotPollV1::Missed { slot }) => {
                    self.acknowledge_missed_slot(slot, observed)
                        .unwrap_or_else(|_| {
                            fatal_invariant_or_shutdown_static(
                                "retained cancellation lost missed slot",
                            )
                        });
                    return self;
                }
                Ok(_) => {}
                Err(_) => {
                    fatal_invariant_or_shutdown_static("retained cancellation schedule failure")
                }
            }
        }
        if let Some((slot, _)) = self.retained_preparation {
            if self.claimed || slot != self.timeline.next_index() {
                fatal_invariant_or_shutdown_static(
                    "retained cancellation lost reservation identity",
                );
            }
            let deadline = self
                .timeline
                .deadline(slot)
                .map_err(IcmpRealtimeScheduleErrorV1::from)
                .and_then(|deadline| self.anchor.monotonic_at(deadline))
                .unwrap_or_else(|_| {
                    fatal_invariant_or_shutdown_static("retained cancellation deadline failed")
                });
            increment(&mut self.evidence.assigned_slots).unwrap_or_else(|_| {
                fatal_invariant_or_shutdown_static("retained cancellation counter overflow")
            });
            // This is an already-reserved owner, not a new preparation or
            // syscall claim. Cancellation cannot depend on fresh eligibility.
            self.claimed = true;
            let cause = IcmpSlotTerminalCausalEvidenceV1 {
                slot,
                deadline,
                submission: IcmpSlotAttemptSubmissionV1::PreparationCancelled(observed),
            };
            let _terminal = self.complete_attempt_inner(cause).unwrap_or_else(|_| {
                fatal_invariant_or_shutdown_static("retained cancellation terminal failed")
            });
            return self;
        }
        // A control preparation that failed before reserving still goes
        // through ordinary due admission; it has no retained slot to cancel.
        let mut returned = None;
        let _terminal = self
            .claim_due_owned_or_restore(observed, &mut returned)
            .unwrap_or_else(|_| {
                fatal_invariant_or_shutdown_static("unprepared cancellation lost slot")
            })
            .complete_backend_preparation_rejected()
            .unwrap_or_else(|_| {
                fatal_invariant_or_shutdown_static("unprepared cancellation terminal failed")
            });
        returned.unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("cancelled schedule not returned")
        })
    }

    fn complete_attempt_inner(
        &mut self,
        cause: IcmpSlotTerminalCausalEvidenceV1,
    ) -> Result<IcmpSlotSubmissionV1, IcmpRealtimeScheduleErrorV1> {
        let IcmpSlotTerminalCausalEvidenceV1 {
            slot,
            deadline,
            submission,
        } = cause;
        if !self.claimed || slot != self.timeline.next_index() {
            return Err(IcmpRealtimeScheduleErrorV1::SlotIdentityMismatch);
        }
        let mut primary = 0;
        let (result, finished_at) = match submission {
            IcmpSlotAttemptSubmissionV1::Authorized(submitted_at) => {
                let lateness = submitted_at
                    .checked_duration_since(deadline)
                    .ok_or(IcmpRealtimeScheduleErrorV1::SubmissionBeforeDeadline)?;
                increment(&mut self.evidence.on_time_submissions)?;
                let preparation_slack = self
                    .retained_preparation
                    .and_then(|(_, prepared_at)| deadline.checked_duration_since(prepared_at))
                    .and_then(|slack| u64::try_from(slack.as_nanos()).ok());
                if let Some(settings) = self.timing_feedback.submitted_on_time(
                    preparation_slack,
                    self.timing_capture.observed_wake_slack(deadline),
                ) {
                    self.apply_local_timing(settings);
                }
                self.evidence.maximum_lateness_ns = self
                    .evidence
                    .maximum_lateness_ns
                    .max(duration_ns(lateness)?);
                (
                    IcmpSlotSubmissionV1::OnTime { slot, lateness },
                    submitted_at,
                )
            }
            IcmpSlotAttemptSubmissionV1::WindowExpired(rejected_at) => {
                let lateness = rejected_at
                    .checked_duration_since(deadline)
                    .ok_or(IcmpRealtimeScheduleErrorV1::SubmissionBeforeDeadline)?;
                self.incomplete = true;
                let window_end = self.anchor.monotonic_at(self.window_end_utc(slot)?)?;
                if self.timing_capture.wake_was_late(window_end) {
                    primary = 2;
                    increment(&mut self.evidence.wake_late)?;
                    if let Some(settings) = self.timing_feedback.wake_late() {
                        self.apply_local_timing(settings);
                    }
                } else if self.timing_capture.revalidation_was_late(window_end) {
                    primary = 3;
                    increment(&mut self.evidence.revalidation_late)?;
                } else if self
                    .timing_capture
                    .descriptor_acquisition_was_late(window_end)
                {
                    primary = 4;
                    increment(&mut self.evidence.descriptor_acquire_late)?;
                } else {
                    primary = 5;
                    increment(&mut self.evidence.backend_submission_misses)?;
                }
                if primary != 2 {
                    self.timing_feedback.untunable_failure();
                }
                self.evidence.maximum_lateness_ns = self
                    .evidence
                    .maximum_lateness_ns
                    .max(duration_ns(lateness)?);
                (
                    IcmpSlotSubmissionV1::LateNotSubmitted { slot, lateness },
                    rejected_at,
                )
            }
            IcmpSlotAttemptSubmissionV1::PreparationFailed(failed_at)
            | IcmpSlotAttemptSubmissionV1::PreparationCancelled(failed_at) => {
                primary = 1;
                self.incomplete = true;
                increment(&mut self.evidence.preparation_misses)?;
                let lateness = failed_at
                    .checked_duration_since(deadline)
                    .unwrap_or(Duration::ZERO);
                self.evidence.maximum_lateness_ns = self
                    .evidence
                    .maximum_lateness_ns
                    .max(duration_ns(lateness)?);
                if matches!(
                    submission,
                    IcmpSlotAttemptSubmissionV1::PreparationFailed(_)
                ) {
                    if let Some(settings) = self.timing_feedback.preparation_unavailable() {
                        self.apply_local_timing(settings);
                    }
                } else {
                    self.timing_feedback.untunable_failure();
                }
                (IcmpSlotSubmissionV1::NotSubmitted { slot }, failed_at)
            }
            IcmpSlotAttemptSubmissionV1::UnservicedGuard(observed) => {
                primary = 6;
                self.incomplete = true;
                increment(&mut self.evidence.missed_before_service)?;
                let lateness = observed
                    .checked_duration_since(deadline)
                    .unwrap_or(Duration::ZERO);
                self.evidence.maximum_lateness_ns = self
                    .evidence
                    .maximum_lateness_ns
                    .max(duration_ns(lateness)?);
                self.timing_feedback.skipped_slots(1);
                (IcmpSlotSubmissionV1::NotSubmitted { slot }, observed)
            }
            IcmpSlotAttemptSubmissionV1::Pending => {
                return Err(IcmpRealtimeScheduleErrorV1::SlotIdentityMismatch);
            }
        };
        self.claimed = false;
        self.publish_timing_terminal(slot, 1, primary, finished_at)?;
        self.retained_preparation = None;
        self.timeline.advance_by(self.assignment.stride())?;
        self.activate_pending_rebase(finished_at)?;
        Ok(result)
    }
}

impl<'schedule> AuthorizedIcmpSlotV1<'schedule> {
    pub(crate) fn enter_backend_after_descriptor(
        mut self,
        observation: crate::net::managed_socket::DescriptorAcquisitionEvidenceV1,
    ) -> Result<EnteredIcmpSlotV1<'schedule>, IcmpSlotAuthorizationFailureV1> {
        let due = self
            .due
            .as_mut()
            .ok_or(IcmpSlotAuthorizationFailureV1::Invariant(
                IcmpRealtimeScheduleErrorV1::SlotIdentityMismatch,
            ))?;
        let schedule = due
            .schedule
            .as_mut()
            .ok_or(IcmpSlotAuthorizationFailureV1::Invariant(
                IcmpRealtimeScheduleErrorV1::SlotIdentityMismatch,
            ))?;
        observation.project_into(&mut schedule.timing_capture);
        self.enter_backend_with_clock(&SystemMonotonicClockV1)
    }
    /// Rechecks the absolute window with an internally sampled timestamp.
    /// Failure terminalizes without returning a permission that can call the
    /// backend, so a closed slot can never be submitted as catch-up traffic.
    #[cfg(test)]
    pub(crate) fn enter_backend(
        self,
    ) -> Result<EnteredIcmpSlotV1<'schedule>, IcmpSlotAuthorizationFailureV1> {
        self.enter_backend_with_clock(&SystemMonotonicClockV1)
    }

    pub(super) fn enter_backend_with_clock<Clock>(
        mut self,
        clock: &Clock,
    ) -> Result<EnteredIcmpSlotV1<'schedule>, IcmpSlotAuthorizationFailureV1>
    where
        Clock: MonotonicClockV1<Instant = Instant, Duration = Duration>,
    {
        let entered_at = clock.sample();
        let mut due = self
            .due
            .take()
            .ok_or(IcmpRealtimeScheduleErrorV1::SlotIdentityMismatch)
            .map_err(IcmpSlotAuthorizationFailureV1::Invariant)?;
        if let Some(schedule) = due.schedule.as_mut() {
            schedule.timing_capture.syscall_boundary(entered_at);
        }
        if entered_at < due.deadline {
            // Reject before minting a permission to call the backend. Checking
            // only in completion would detect an early send after it happened.
            if let Some(schedule) = due.schedule.as_mut() {
                schedule.incomplete = true;
                schedule.fatal_poll_failure = true;
            }
            due.submission = IcmpSlotAttemptSubmissionV1::PreparationFailed(entered_at);
            let _terminal = due
                .complete()
                .map_err(IcmpSlotAuthorizationFailureV1::Invariant)?;
            return Err(IcmpSlotAuthorizationFailureV1::Invariant(
                IcmpRealtimeScheduleErrorV1::SubmissionBeforeDeadline,
            ));
        }
        if entered_at <= due.window_end {
            due.submission = IcmpSlotAttemptSubmissionV1::Authorized(entered_at);
            Ok(EnteredIcmpSlotV1 {
                due: std::mem::ManuallyDrop::new(Some(due)),
                entered_at,
            })
        } else {
            due.submission = IcmpSlotAttemptSubmissionV1::WindowExpired(entered_at);
            let submission = due
                .complete()
                .map_err(IcmpSlotAuthorizationFailureV1::Invariant)?;
            Err(IcmpSlotAuthorizationFailureV1::WindowExpired {
                attempted_at: entered_at,
                submission,
            })
        }
    }
}

impl<'schedule> EnteredIcmpSlotV1<'schedule> {
    #[cfg(test)]
    pub(crate) fn assert_actual_descriptor_observed_for_test(&self) {
        self.due
            .as_ref()
            .expect("entered slot")
            .schedule
            .as_ref()
            .expect("exact schedule")
            .timing_capture
            .assert_descriptor_observed_for_test(self.entered_at);
    }
    pub(crate) const fn entered_at(&self) -> Instant {
        self.entered_at
    }

    /// Consumes the exact entered slot after the closed backend operation has
    /// returned. There is deliberately no caller-provided result, reason,
    /// timestamp, evidence value, or separate authority to pair with this
    /// transition.
    pub(crate) fn complete_after_backend_return(
        mut self,
    ) -> Result<IcmpSlotSubmissionV1, IcmpRealtimeScheduleErrorV1> {
        self.due
            .take()
            .ok_or(IcmpRealtimeScheduleErrorV1::SlotIdentityMismatch)?
            .complete()
    }
}

impl Drop for EnteredIcmpSlotV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-worker-support-pacing-slot-authorization-enteredicmpslot-drop|drop"]
    fn drop(&mut self) {
        if self.due.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(9));
            #[cfg(test)]
            record_slot_abandonment_for_test(2);
        }
    }
}

impl Drop for AuthorizedIcmpSlotV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-worker-support-pacing-slot-authorization-authorizedicmpslot-drop|drop"]
    fn drop(&mut self) {
        if self.due.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(control_send_emergency_failure_code(10));
            #[cfg(test)]
            record_slot_abandonment_for_test(1);
        }
    }
}
