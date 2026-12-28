use super::{
    IcmpRealtimeScheduleErrorV1, IcmpRealtimeScheduleV1, IcmpRealtimeTransmitDirectionV1,
    IcmpSlotAuthorizationFailureV1, IcmpSlotPollV1, IcmpSlotSubmissionV1, UtcPhaseAnchorV1,
    UtcPhaseRebaseV1, validate_runtime_parallelism,
};
use crate::allocation_test_support::count_allocations;
use crate::atomic_core::MonotonicClockV1;
use crate::cli::WorkerFlowMode;
use crate::net::packet_transaction::pacing::IcmpPacketStageV1::Parse;
use crate::net::packet_transaction::pacing::IcmpRealtimeTimingProfileV1;
use crate::net::packet_transaction::pacing::execution_domain::IcmpExecutionIdentityV1;
use crate::net::packet_transaction::pacing::finality::reset_slot_abandonment_evidence_for_test;
use crate::net::packet_transaction::pacing::slot_authorization::AuthorizedIcmpSlotV1;
use crate::net::packet_transaction::pacing::slot_authorization::EnteredIcmpSlotV1;
use crate::test_timing::REALTIME_SLOT_EXPIRY_WAIT;
use pkthere_runtime_profile::{
    CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1, IcmpTimingTuningProfileV1,
    SYNC_SUBMISSION_WINDOW_V1,
};
use std::time::{Duration, Instant};

#[derive(Clone, Copy)]
pub(super) struct FixedSlotClockV1(pub(super) Instant);

impl MonotonicClockV1 for FixedSlotClockV1 {
    type Instant = Instant;
    type Duration = Duration;
    fn sample(&self) -> Instant {
        self.0
    }
    fn checked_add(&self, instant: Instant, duration: Duration) -> Option<Instant> {
        instant.checked_add(duration)
    }
}

pub(super) fn schedule(
    pps: u32,
    worker: usize,
    workers: usize,
    utc: u64,
) -> (Instant, IcmpRealtimeScheduleV1) {
    let now = Instant::now();
    let anchor = UtcPhaseAnchorV1::modeled(utc, now);
    let schedule = IcmpRealtimeScheduleV1::new(pps, worker, workers, anchor, now)
        .expect("representable schedule");
    (now, schedule)
}

fn terminalize_at(
    attempt: super::DueIcmpSlotV1<'_>,
    attempted_at: Instant,
) -> Result<IcmpSlotSubmissionV1, IcmpRealtimeScheduleErrorV1> {
    let preparation_completed_at = attempt.modeled_preparation_completion();
    match attempt.authorize_syscall_at(preparation_completed_at) {
        Ok(authorized) => {
            match authorized.enter_backend_with_clock(&FixedSlotClockV1(attempted_at)) {
                Ok(entered) => entered.complete_after_backend_return(),
                Err(IcmpSlotAuthorizationFailureV1::WindowExpired { submission, .. }) => {
                    Ok(submission)
                }
                Err(IcmpSlotAuthorizationFailureV1::PreparationGuardClosed {
                    submission, ..
                }) => Ok(submission),
                Err(IcmpSlotAuthorizationFailureV1::Invariant(error)) => Err(error),
            }
        }
        Err(IcmpSlotAuthorizationFailureV1::WindowExpired { submission, .. }) => Ok(submission),
        Err(IcmpSlotAuthorizationFailureV1::PreparationGuardClosed { submission, .. }) => {
            Ok(submission)
        }
        Err(IcmpSlotAuthorizationFailureV1::Invariant(error)) => Err(error),
    }
}

pub(super) fn fail_preparation_at(
    attempt: super::DueIcmpSlotV1<'_>,
    attempted_at: Instant,
) -> IcmpSlotSubmissionV1 {
    match attempt.authorize_syscall_at(attempted_at) {
        Err(IcmpSlotAuthorizationFailureV1::PreparationGuardClosed { submission, .. })
        | Err(IcmpSlotAuthorizationFailureV1::WindowExpired { submission, .. }) => submission,
        Err(IcmpSlotAuthorizationFailureV1::Invariant(error)) => {
            panic!("preparation terminal invariant: {error:?}")
        }
        Ok(_) => panic!("late preparation unexpectedly authorized a syscall"),
    }
}

#[test]
fn disjoint_sequence_owners_each_receive_the_requested_per_owner_timeline() {
    let now = Instant::now();
    let anchor = UtcPhaseAnchorV1::modeled(0, now);
    let mut worker0 =
        IcmpRealtimeScheduleV1::new(3, 0, 2, anchor, now).expect("worker zero schedule");
    let mut worker1 =
        IcmpRealtimeScheduleV1::new(3, 1, 2, anchor, now).expect("worker one schedule");
    assert_eq!(worker0.worker(), 0);
    assert_eq!(worker1.worker(), 1);
    assert_eq!(worker0.socket_worker_lane(), 0);
    assert_eq!(worker1.socket_worker_lane(), 2);
    assert_eq!(
        worker1.transmit_direction(),
        IcmpRealtimeTransmitDirectionV1::ClientToUpstream
    );
    // Directional worker/lane ownership is the structural partition. Each
    // disjoint owner receives the complete requested rate; worker count never
    // divides the sequence-consuming rate configured for an owner.
    assert!(worker0.slot_ready_for_prestage(now).is_ok());
    assert!(worker1.slot_ready_for_prestage(now).is_ok());
    assert_eq!(worker0.timeline.next_index(), worker1.timeline.next_index());
}

#[test]
fn shared_workers_partition_one_owner_but_disjoint_owners_keep_the_full_rate() {
    let now = Instant::now();
    let anchor = UtcPhaseAnchorV1::modeled(0, now);
    for mode in [WorkerFlowMode::SharedFlow, WorkerFlowMode::SingleFlow] {
        let mut observed = Vec::new();
        for worker in 0..8 {
            let mut schedule =
                IcmpRealtimeScheduleV1::new_for_topology(1_000, worker, 8, mode, anchor, now)
                    .expect("topology-bound schedule");
            schedule.service_activated = true;
            let first = schedule.timeline.next_index();
            let deadline = anchor
                .monotonic_at(schedule.timeline.next_deadline().expect("deadline"))
                .expect("mapped deadline");
            let mut returned = None;
            let due = schedule
                .claim_due_owned(deadline, &mut returned)
                .expect("claim owner slot");
            assert!(matches!(
                terminalize_at(due, deadline).expect("complete owner slot"),
                IcmpSlotSubmissionV1::OnTime { .. }
            ));
            schedule = returned.take().expect("return exact owner");
            observed.push((first, schedule.timeline.next_index()));
        }
        match mode {
            WorkerFlowMode::SharedFlow => assert_eq!(
                observed,
                vec![
                    (8, 16),
                    (1, 9),
                    (2, 10),
                    (3, 11),
                    (4, 12),
                    (5, 13),
                    (6, 14),
                    (7, 15)
                ]
            ),
            WorkerFlowMode::SingleFlow => assert_eq!(observed, vec![(1, 2); 8]),
        }
    }
}

#[test]
fn slot_is_claimed_only_inside_its_absolute_window() {
    let rate = CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
    let (now, mut schedule) = schedule(rate, 0, 1, 0);
    let deadline = now + Duration::from_nanos(1_000_000_000 / u64::from(rate));
    assert!(matches!(
        schedule.poll(now).expect("initial poll"),
        IcmpSlotPollV1::BeforeGuard { .. }
    ));
    assert!(matches!(
        schedule
            .poll(deadline - Duration::from_micros(1))
            .expect("guard poll"),
        IcmpSlotPollV1::Guard { .. }
    ));
    let mut returned = None;
    let attempt = schedule
        .claim_due_owned(deadline, &mut returned)
        .expect("due claim");
    let submission =
        terminalize_at(attempt, deadline + SYNC_SUBMISSION_WINDOW_V1 / 2).expect("submission");
    assert!(matches!(
        submission,
        IcmpSlotSubmissionV1::OnTime { slot: 1, .. }
    ));
}

#[test]
fn syscall_submission_window_includes_both_exact_boundaries() {
    let rate = CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
    let period = Duration::from_nanos(1_000_000_000 / u64::from(rate));
    let (now, mut schedule) = schedule(rate, 0, 1, 0);
    let deadline = now + period;
    let mut returned = None;
    let attempt = schedule
        .claim_due_owned(deadline, &mut returned)
        .expect("claim lower boundary");
    let submission = terminalize_at(attempt, deadline).expect("lower-boundary submission");
    schedule = returned.take().expect("returned lower-boundary schedule");
    assert!(matches!(submission, IcmpSlotSubmissionV1::OnTime { .. }));

    let upper_deadline = now + period * 2;
    let upper_window = upper_deadline + SYNC_SUBMISSION_WINDOW_V1;
    let attempt = schedule
        .claim_due_owned(upper_deadline, &mut returned)
        .expect("claim upper boundary");
    let submission = terminalize_at(attempt, upper_window).expect("upper-boundary submission");
    assert!(matches!(submission, IcmpSlotSubmissionV1::OnTime { .. }));
}

#[test]
fn pre_deadline_submission_timestamp_fails_closed() {
    let (now, schedule) = schedule(10, 0, 1, 0);
    let deadline = now + Duration::from_millis(100);
    let mut returned = None;
    let attempt = schedule
        .claim_due_owned(deadline, &mut returned)
        .expect("claim");
    assert!(matches!(
        terminalize_at(attempt, deadline - Duration::from_nanos(1)),
        Err(IcmpRealtimeScheduleErrorV1::SubmissionBeforeDeadline)
    ));
    let mut restored = returned
        .take()
        .expect("early rejection returns exact schedule");
    let evidence = restored.audit_evidence();
    assert_eq!(evidence.assigned_slots, 1);
    assert_eq!(evidence.on_time_submissions, 0);
    assert_eq!(evidence.preparation_misses, 1);
    assert!(matches!(
        restored.poll(deadline),
        Err(IcmpRealtimeScheduleErrorV1::SlotIdentityMismatch)
    ));
}

#[test]
fn packet_stage_is_rejected_before_its_bound_can_overlap_the_guard() {
    let (now, mut schedule) = schedule(10, 0, 1, 0);
    let deadline = now + Duration::from_millis(100);
    assert!(
        schedule
            .permits_packet_stage(
                super::IcmpPacketStageV1::Parse,
                deadline - Duration::from_micros(6),
            )
            .expect("outside guard with one stage budget")
    );
    assert!(
        !schedule
            .permits_packet_stage(
                super::IcmpPacketStageV1::Parse,
                deadline - Duration::from_micros(5),
            )
            .expect("stage would overlap guard")
    );
    assert!(
        !schedule
            .permits_packet_stage(super::IcmpPacketStageV1::Receive, deadline)
            .expect("due slot has priority")
    );
}

#[test]
#[doc = "pkthere-evidence|icmp-stage-by-stage-admission|ICMP-SLOT-ADMISSION-GUARD-001|production-core|native|net::packet_transaction::pacing::tests::each_bounded_stage_requires_a_fresh_clock_admission"]
fn each_bounded_stage_requires_a_fresh_clock_admission() {
    let (now, mut schedule) = schedule(10, 0, 1, 0);
    let deadline = now + Duration::from_millis(100);
    assert!(
        schedule
            .permits_packet_stage(
                super::IcmpPacketStageV1::Receive,
                deadline - SYNC_SUBMISSION_WINDOW_V1,
            )
            .expect("receive stage admission")
    );
    assert!(
        !schedule
            .permits_packet_stage(
                super::IcmpPacketStageV1::Parse,
                deadline - Duration::from_micros(5),
            )
            .expect("fresh parse-stage admission")
    );
    assert!(
        !schedule
            .admit_received_packet_parse_with_clock(&FixedSlotClockV1(
                deadline - Duration::from_micros(5),
            ))
            .expect("actual parse admission rejects and records its own cause")
    );
    let evidence = schedule.audit_evidence();
    assert_eq!(evidence.busy_stage_misses, 1);
    assert!(schedule.incomplete());
}

#[test]
fn missed_slot_is_never_caught_up() {
    let (now, mut schedule) = schedule(10, 0, 1, 0);
    let missed = schedule
        .poll(now + Duration::from_millis(130))
        .expect("late poll");
    assert_eq!(missed, IcmpSlotPollV1::Missed { slot: 1 });
    schedule
        .acknowledge_missed_slot(1, now + Duration::from_millis(130))
        .expect("missed slot finality");
    assert!(schedule.incomplete());
    assert!(matches!(
        schedule
            .poll(now + Duration::from_millis(130))
            .expect("future poll"),
        IcmpSlotPollV1::BeforeGuard { .. }
    ));
}

#[test]
fn skipped_range_overflow_cannot_advance_the_schedule_or_partially_publish_counts() {
    let (now, mut schedule) = schedule(10, 0, 1, 0);
    schedule.evidence.assigned_slots = u64::MAX - 1;
    let before = schedule.timeline.next_index();
    assert_eq!(
        schedule.acknowledge_missed_slot(before, now + Duration::from_millis(350)),
        Err(IcmpRealtimeScheduleErrorV1::DeadlineExhausted)
    );
    assert_eq!(schedule.timeline.next_index(), before);
    assert_eq!(schedule.evidence.assigned_slots, u64::MAX - 1);
    assert_eq!(schedule.evidence.missed_before_service, 0);
}

#[test]
fn claimed_slot_rejects_late_syscall_before_submission() {
    let (now, mut schedule) = schedule(10, 0, 1, 0);
    let deadline = now + Duration::from_millis(100);
    let mut returned = None;
    let attempt = schedule
        .claim_due_owned(deadline, &mut returned)
        .expect("claim");
    let submission = terminalize_at(attempt, deadline + Duration::from_millis(30))
        .expect("late rejection finality");
    schedule = returned.take().expect("returned late schedule");
    assert!(matches!(
        submission,
        IcmpSlotSubmissionV1::LateNotSubmitted { slot: 1, .. }
    ));
    assert!(schedule.incomplete());
}

#[test]
fn backend_entry_revalidation_closes_the_slot_without_a_submit_permit() {
    let pps = pkthere_runtime_profile::CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
    let (now, schedule) = schedule(pps, 0, 1, 0);
    let deadline = now + Duration::from_nanos(1_000_000_000 / u64::from(pps));
    let mut returned = None;
    let attempt = schedule
        .claim_due_owned(deadline, &mut returned)
        .expect("claim realtime slot");
    let preparation_completed_at = attempt.modeled_preparation_completion();
    let authorization = attempt
        .authorize_syscall_at(preparation_completed_at)
        .expect("initial deadline authorization");
    std::thread::sleep(REALTIME_SLOT_EXPIRY_WAIT);
    let failure = match authorization.enter_backend() {
        Err(failure) => failure,
        Ok(_) => panic!("closed window minted backend-entry permission"),
    };
    assert!(matches!(
        failure,
        IcmpSlotAuthorizationFailureV1::WindowExpired {
            submission: IcmpSlotSubmissionV1::LateNotSubmitted { .. },
            ..
        }
    ));
    let returned = returned.take().expect("terminalized schedule returned");
    let evidence = returned.audit_evidence();
    assert_eq!(evidence.on_time_submissions, 0);
    assert_eq!(evidence.backend_submission_misses, 1);
}

#[test]
#[doc = "pkthere-evidence|icmp-realtime-preparation-before-guard|ICMP-REALTIME-SLOT-001|production-core|native|net::packet_transaction::pacing::tests::preparation_finishing_at_the_guard_cannot_mint_backend_authority"]
fn preparation_finishing_at_the_guard_cannot_mint_backend_authority() {
    let pps = pkthere_runtime_profile::CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
    let (now, schedule) = schedule(pps, 0, 1, 0);
    let deadline = now + Duration::from_nanos(1_000_000_000 / u64::from(pps));
    let mut returned = None;
    let attempt = schedule
        .claim_due_owned(deadline - Duration::from_micros(3), &mut returned)
        .expect("claim prestage slot");
    let guard_start = deadline - Duration::from_micros(2);
    let failure = match attempt.authorize_syscall_at(guard_start) {
        Err(failure) => failure,
        Ok(_) => panic!("guard-closed preparation minted backend authority"),
    };
    assert!(matches!(
        failure,
        IcmpSlotAuthorizationFailureV1::PreparationGuardClosed {
            submission: IcmpSlotSubmissionV1::NotSubmitted { slot: 1 },
            ..
        }
    ));
    let returned = returned.take().expect("terminalized schedule returned");
    let evidence = returned.audit_evidence();
    assert_eq!(evidence.on_time_submissions, 0);
    assert_eq!(evidence.preparation_misses, 1);
    assert_eq!(evidence.syscall_failures, 0);
}

#[test]
fn claimed_slot_abandonment_does_not_run_normal_schedule_finality() {
    reset_slot_abandonment_evidence_for_test();
    let (now, schedule) = schedule(10, 0, 1, 0);
    let deadline = now + Duration::from_millis(100);
    let mut returned = None;
    let attempt = schedule
        .claim_due_owned(deadline, &mut returned)
        .expect("claim");
    drop(attempt);
    assert!(
        returned.is_none(),
        "abandonment Drop must retain authority instead of running normal finality"
    );
    assert_eq!(
        super::finality::slot_abandonment_evidence_for_test(),
        [1, 0, 0],
        "the due-slot Drop must publish exactly one fixed abandonment identity"
    );
}

#[test]
#[doc = "pkthere-evidence|icmp-slot-abandonment-fixed-evidence|ICMP-SLOT-CONSUMING-TRANSACTION-001|production-core|native|net::packet_transaction::pacing::tests::slot_typestate_abandonment_retains_authority_without_allocating"]
#[doc = "pkthere-allocation-evidence|allocation-drop-due-icmp-slot|drop"]
#[doc = "pkthere-allocation-evidence|allocation-drop-worker-support-pacing-slot-authorization-enteredicmpslot-drop|drop"]
#[doc = "pkthere-allocation-evidence|allocation-drop-worker-support-pacing-slot-authorization-authorizedicmpslot-drop|drop"]
fn slot_typestate_abandonment_retains_authority_without_allocating() {
    reset_slot_abandonment_evidence_for_test();

    let (now, due_schedule) = schedule(10, 0, 1, 0);
    let mut due_return = None;
    let due: super::DueIcmpSlotV1<'_> = due_schedule
        .claim_due_owned(now + Duration::from_millis(100), &mut due_return)
        .expect("due claim");
    let ((), due_allocations) = count_allocations(|| drop(due));
    assert_eq!(due_allocations, 0);
    assert!(due_return.is_none(), "due Drop returned schedule authority");

    let (now, authorized_schedule) = schedule(10, 0, 1, 0);
    let mut authorized_return = None;
    let due = authorized_schedule
        .claim_due_owned(now + Duration::from_millis(100), &mut authorized_return)
        .expect("authorized claim");
    let preparation_completed_at = due.modeled_preparation_completion();
    let authorized: AuthorizedIcmpSlotV1 = due
        .authorize_syscall_at(preparation_completed_at)
        .expect("authorize before guard");
    let ((), authorized_allocations) = count_allocations(|| drop(authorized));
    assert_eq!(authorized_allocations, 0);
    assert!(
        authorized_return.is_none(),
        "authorized Drop returned schedule authority"
    );

    let (now, entered_schedule) = schedule(10, 0, 1, 0);
    let deadline = now + Duration::from_millis(100);
    let mut entered_return = None;
    let due = entered_schedule
        .claim_due_owned(deadline, &mut entered_return)
        .expect("entered claim");
    let preparation_completed_at = due.modeled_preparation_completion();
    let authorized = due
        .authorize_syscall_at(preparation_completed_at)
        .expect("authorize entered slot");
    let entered: EnteredIcmpSlotV1 = authorized
        .enter_backend_with_clock(&FixedSlotClockV1(deadline))
        .expect("enter backend within window");
    let ((), entered_allocations) = count_allocations(|| drop(entered));
    assert_eq!(entered_allocations, 0);
    assert!(
        entered_return.is_none(),
        "entered Drop returned schedule authority"
    );

    assert_eq!(
        super::finality::slot_abandonment_evidence_for_test(),
        [1, 1, 1],
        "each armed typestate must publish exactly one fixed abandonment identity"
    );
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-icmp-realtime-schedule|drop"]
fn claimed_schedule_armed_drop_is_allocation_free() {
    let (_, mut schedule) = schedule(10, 0, 1, 0);
    // Exercise the fatal claimed-state destructor directly. The due-slot test
    // separately verifies that a real claim retains its exact schedule.
    schedule.claimed = true;
    let schedule: IcmpRealtimeScheduleV1 = schedule;
    let ((), allocations) = count_allocations(|| drop(schedule));
    assert_eq!(allocations, 0);
}

#[test]
fn claimed_slot_is_terminalized_when_async_control_is_not_ready() {
    let (now, mut schedule) = schedule(10, 0, 1, 0);
    let deadline = now + Duration::from_millis(100);
    let mut returned = None;
    let attempt = schedule
        .claim_due_owned(deadline, &mut returned)
        .expect("claim");
    assert!(matches!(
        fail_preparation_at(attempt, deadline),
        IcmpSlotSubmissionV1::NotSubmitted { .. }
    ));
    schedule = returned.take().expect("returned preparation schedule");
    assert!(matches!(
        schedule.poll(deadline).expect("next assigned slot"),
        IcmpSlotPollV1::BeforeGuard { .. }
    ));
    let evidence = schedule.audit_evidence();
    assert_eq!(evidence.assigned_slots, 1);
    assert_eq!(evidence.on_time_submissions, 0);
    assert_eq!(evidence.preparation_misses, 1);
    assert_eq!(evidence.syscall_failures, 0);
}

#[test]
fn async_control_that_misses_the_claimed_window_is_a_preparation_miss() {
    let (now, mut schedule) = schedule(10, 0, 1, 0);
    let deadline = now + Duration::from_millis(100);
    let mut returned = None;
    let attempt = schedule
        .claim_due_owned(deadline, &mut returned)
        .expect("claim");
    let after_window = deadline + Duration::from_millis(26);

    assert!(attempt.preparation_window_expired(after_window));
    assert!(matches!(
        fail_preparation_at(attempt, after_window),
        IcmpSlotSubmissionV1::NotSubmitted { .. }
    ));
    schedule = returned.take().expect("returned preparation schedule");
    let evidence = schedule.audit_evidence();
    assert_eq!(evidence.assigned_slots, 1);
    assert_eq!(evidence.preparation_misses, 1);
    assert_eq!(evidence.syscall_failures, 0);
    assert!(schedule.incomplete());
}

#[test]
fn completion_capacity_is_a_preparation_miss_not_sequence_or_syscall_failure() {
    let (now, mut schedule) = schedule(10, 0, 1, 0);
    let deadline = now + Duration::from_millis(100);
    let mut returned = None;
    let attempt = schedule
        .claim_due_owned(deadline, &mut returned)
        .expect("claim");
    assert!(matches!(
        fail_preparation_at(attempt, deadline),
        IcmpSlotSubmissionV1::NotSubmitted { .. }
    ));
    schedule = returned.take().expect("returned preparation schedule");
    let evidence = schedule.audit_evidence();
    assert_eq!(evidence.preparation_misses, 1);
    assert_eq!(evidence.syscall_failures, 0);
    assert_eq!(evidence.on_time_submissions, 0);
}

#[test]
fn realtime_evidence_distinguishes_on_time_late_and_missed_before_service() {
    let (now, mut schedule) = schedule(10, 0, 1, 0);
    let first = now + Duration::from_millis(100);
    let mut returned = None;
    let attempt = schedule
        .claim_due_owned(first, &mut returned)
        .expect("claim first");
    let submission = terminalize_at(attempt, first).expect("on-time first slot");
    schedule = returned.take().expect("returned first schedule");
    assert_eq!(
        submission,
        IcmpSlotSubmissionV1::OnTime {
            slot: 1,
            lateness: Duration::ZERO,
        }
    );
    let second = now + Duration::from_millis(200);
    let attempt = schedule
        .claim_due_owned(second, &mut returned)
        .expect("claim second");
    let submission =
        terminalize_at(attempt, second + Duration::from_millis(30)).expect("late second slot");
    schedule = returned.take().expect("returned second schedule");
    assert_eq!(
        submission,
        IcmpSlotSubmissionV1::LateNotSubmitted {
            slot: 2,
            lateness: Duration::from_millis(30),
        }
    );
    schedule
        .acknowledge_missed_slot(3, now + Duration::from_millis(330))
        .expect("missed third slot");
    let evidence = schedule.audit_evidence();
    assert_eq!(evidence.assigned_slots, 3);
    assert_eq!(evidence.on_time_submissions, 1);
    assert_eq!(evidence.backend_submission_misses, 1);
    assert_eq!(evidence.missed_before_service, 1);
    assert_eq!(evidence.maximum_lateness_ns, 30_000_000);
}

#[test]
fn utc_rebase_is_rejected_after_activation_and_never_changes_the_armed_slot() {
    let (now, mut schedule) = schedule(10, 0, 1, 0);
    let first_deadline = now + Duration::from_millis(100);
    assert!(
        schedule
            .publish_phase_rebase(UtcPhaseRebaseV1::modeled(2, 10_000_000, now))
            .is_err()
    );
    assert_eq!(schedule.phase_generation(), 1);
    let mut returned = None;
    let attempt = schedule
        .claim_due_owned(first_deadline, &mut returned)
        .expect("claim original phase slot");
    let submission = terminalize_at(attempt, first_deadline).expect("complete original phase slot");
    schedule = returned.take().expect("returned rebased schedule");
    assert!(matches!(
        submission,
        IcmpSlotSubmissionV1::OnTime { slot: 1, .. }
    ));
    assert_eq!(schedule.phase_generation(), 1);
    assert!(matches!(
        schedule.poll(first_deadline).expect("rebased future slot"),
        IcmpSlotPollV1::BeforeGuard { .. }
    ));
}

#[test]
fn backward_utc_rebase_is_rejected_without_moving_the_next_deadline() {
    let (now, mut schedule) = schedule(10, 0, 1, 0);
    let first_deadline = now + Duration::from_millis(100);
    assert!(
        schedule
            .publish_phase_rebase(UtcPhaseRebaseV1::modeled(
                2,
                0,
                now + Duration::from_millis(20),
            ))
            .is_err()
    );
    let mut returned = None;
    let attempt = schedule
        .claim_due_owned(first_deadline, &mut returned)
        .expect("claim original slot");
    let submission = terminalize_at(attempt, first_deadline).expect("complete original slot");
    schedule = returned.take().expect("returned backward-rebase schedule");
    assert!(matches!(
        submission,
        IcmpSlotSubmissionV1::OnTime { slot: 1, .. }
    ));
    assert_eq!(schedule.phase_generation(), 1);
    assert!(matches!(
        schedule.poll(first_deadline).expect("future rebased slot"),
        IcmpSlotPollV1::BeforeGuard { .. }
    ));
}

#[test]
fn stale_or_duplicate_utc_rebase_is_rejected() {
    let now = Instant::now();
    let mut schedule = IcmpRealtimeScheduleV1::new_for_topology(
        10,
        0,
        1,
        WorkerFlowMode::SingleFlow,
        UtcPhaseAnchorV1::modeled(0, now),
        now,
    )
    .expect("unstarted calibration timeline");
    schedule
        .publish_phase_rebase(UtcPhaseRebaseV1::modeled(2, 0, now))
        .expect("first future phase");
    assert_eq!(
        schedule.publish_phase_rebase(UtcPhaseRebaseV1::modeled(2, 0, now)),
        Err(IcmpRealtimeScheduleErrorV1::StalePhaseGeneration)
    );
}

#[test]
fn certified_per_owner_rate_is_the_runtime_ceiling() {
    let now = Instant::now();
    let anchor = UtcPhaseAnchorV1::modeled(0, now);
    assert!(
        IcmpRealtimeScheduleV1::new(
            pkthere_test_support::release_contract::CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1,
            0,
            1,
            anchor,
            now,
        )
        .is_ok()
    );
    let eight_worker_result = IcmpRealtimeScheduleV1::new(
        pkthere_test_support::release_contract::CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1,
        0,
        8,
        anchor,
        now,
    );
    assert!(eight_worker_result.is_ok());
    assert!(matches!(
        IcmpRealtimeScheduleV1::new(
            pkthere_runtime_profile::CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1 + 1,
            0,
            1,
            anchor,
            now,
        ),
        Err(IcmpRealtimeScheduleErrorV1::RateConfigurationImpossible)
    ));
}

#[test]
fn release_rate_reserves_preparation_without_starving_ingress() {
    let pps =
        pkthere_test_support::release_contract::CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
    let (now, mut schedule) = schedule(pps, 0, 1, 0);
    let mut linux_profile = IcmpRealtimeTimingProfileV1::current();
    linux_profile.hybrid_spin_margin = Duration::from_micros(20);
    schedule.profile = linux_profile
        .validate(pps, 1)
        .expect("release one-worker wait strategy");

    assert_eq!(
        schedule.profile.hybrid_spin_margin,
        Duration::from_micros(3)
    );
    let period = Duration::from_nanos(1_000_000_000 / u64::from(pps));
    assert_eq!(schedule.profile.prestage_margin, period / 4);
    let ingress = schedule.wait_before_guard(now).expect("prestage wait");
    assert_eq!(
        ingress,
        Duration::from_nanos(IcmpTimingTuningProfileV1::TIMER_CHUNK_NS)
    );
    assert!(!schedule.slot_ready_for_prestage(now).expect("ingress turn"));
    assert!(
        !schedule
            .slot_ready_for_prestage(now + ingress)
            .expect("useful-work turn between chunks")
    );
    let early_scheduling_boundary = now + period
        - schedule.profile.slot_guard
        - schedule.profile.prestage_margin
        - schedule.wake_margin;
    assert_eq!(
        schedule
            .wait_before_guard(early_scheduling_boundary)
            .expect("wake-lead useful-work interval"),
        Duration::ZERO
    );
    assert!(
        !schedule
            .slot_ready_for_prestage(early_scheduling_boundary)
            .expect("wake lead does not enlarge preparation authority")
    );
    let now = now + period - period / 4 - schedule.profile.slot_guard;
    assert!(
        schedule
            .slot_ready_for_prestage(now)
            .expect("prestage admission")
    );
    assert_eq!(
        schedule.timing_capture().preparation_path_for_test(),
        (true, false),
        "only an actual pre-guard preparation interval mints eligibility"
    );
    let mut returned = None;
    let attempt = schedule
        .claim_due_owned(now, &mut returned)
        .expect("complete pre-guard interval admits exact slot preparation");
    assert!(matches!(
        fail_preparation_at(attempt, now + Duration::from_secs(1)),
        IcmpSlotSubmissionV1::NotSubmitted { .. }
    ));
    assert!(returned.is_some());

    for (offset, expected, label) in [
        (period - Duration::from_nanos(1), 0_u8, "guard service"),
        (period, 1, "due service"),
        (
            period + SYNC_SUBMISSION_WINDOW_V1 + Duration::from_nanos(1),
            2,
            "missed service",
        ),
    ] {
        let (origin, mut immediate_schedule) = self::schedule(pps, 0, 1, 0);
        let at = origin + offset;
        let observed = immediate_schedule.poll(at).expect("exact slot state");
        assert!(
            matches!(
                (expected, observed),
                (0, IcmpSlotPollV1::Guard { .. })
                    | (1, IcmpSlotPollV1::Due)
                    | (2, IcmpSlotPollV1::Missed { .. })
            ),
            "fixture did not reach {label}"
        );
        assert!(
            immediate_schedule
                .slot_ready_for_prestage(at)
                .expect("immediate slot requires service")
        );
        assert_eq!(
            immediate_schedule
                .timing_capture()
                .preparation_path_for_test(),
            (false, false),
            "{label} must not be relabeled as preparation eligibility"
        );
    }
}

#[test]
fn eight_disjoint_owners_do_not_dilute_the_per_owner_release_rate() {
    let pps =
        pkthere_test_support::release_contract::CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
    let (now, mut schedule) = schedule(pps, 0, 8, 0);
    let mut linux_profile = IcmpRealtimeTimingProfileV1::current();
    linux_profile.hybrid_spin_margin = Duration::from_micros(20);
    schedule.profile = linux_profile
        .validate(pps, 8)
        .expect("release eight-worker wait strategy");

    assert_eq!(
        schedule.profile.hybrid_spin_margin,
        Duration::from_micros(3)
    );
    let period = Duration::from_nanos(1_000_000_000 / u64::from(pps));
    assert_eq!(schedule.profile.prestage_margin, period / 4);
    assert_eq!(
        schedule.wait_before_guard(now).expect("prestage wait"),
        Duration::from_nanos(IcmpTimingTuningProfileV1::TIMER_CHUNK_NS)
    );
}

#[test]
fn execution_identity_binds_the_derived_prestage_and_spin_widths() {
    let pps =
        pkthere_test_support::release_contract::CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
    let now = Instant::now();
    let anchor = UtcPhaseAnchorV1::modeled(0, now);
    let one =
        IcmpRealtimeScheduleV1::new(pps, 0, 1, anchor, now).expect("one-worker execution profile");
    let eight = IcmpRealtimeScheduleV1::new(pps, 0, 8, anchor, now)
        .expect("eight-worker execution profile");
    assert_eq!(
        one.audit_evidence().wait_strategy_identity,
        eight.audit_evidence().wait_strategy_identity,
        "equal per-owner rates have equal wait widths regardless of worker count"
    );
    assert_ne!(
        one.audit_evidence().ownership_topology_identity,
        eight.audit_evidence().ownership_topology_identity,
        "execution-domain identity must still distinguish the ownership topology"
    );
}

#[test]
#[doc = "pkthere-evidence|icmp-adaptive-preparation-bounds|ICMP-TIMING-CERTIFICATION-001|production-core|native|net::packet_transaction::pacing::tests::terminal_feedback_advances_preparation_without_changing_the_contract_or_erasing_misses"]
fn terminal_feedback_advances_preparation_without_changing_the_contract_or_erasing_misses() {
    let pps = pkthere_runtime_profile::CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
    let (_, mut owner) = schedule(pps, 0, 1, 0);
    let original_guard = owner.profile.slot_guard;
    let original_identity = owner.audit_evidence().wait_strategy_identity;
    let period = Duration::from_nanos(1_000_000_000 / u64::from(pps));
    for miss in 1..=16 {
        let deadline = owner
            .anchor
            .monotonic_at(owner.timeline.next_deadline().unwrap())
            .unwrap();
        let mut returned = None;
        let due = owner
            .claim_due_owned(deadline, &mut returned)
            .expect("exact slot");
        assert!(matches!(
            fail_preparation_at(due, deadline),
            IcmpSlotSubmissionV1::NotSubmitted { .. }
        ));
        owner = returned.expect("terminal returned exact authority");
        assert_eq!(owner.audit_evidence().preparation_misses, miss);
        assert!(
            owner.incomplete(),
            "feedback must never erase failure evidence"
        );
        assert_eq!(owner.profile.slot_guard, original_guard);
        assert_eq!(
            owner.audit_evidence().wait_strategy_identity,
            original_identity
        );
        assert_eq!(
            owner.profile.prestage_margin,
            (period / 4 + period / 16 * (miss / 2) as u32).min(period / 2)
        );
        assert!(owner.profile.prestage_margin <= period / 2);
        assert_eq!(
            owner.window_end_utc(owner.timeline.next_index()).unwrap()
                - owner.timeline.next_deadline().unwrap(),
            (period.as_nanos() / 4) as u64
        );
    }
    assert_eq!(owner.profile.prestage_margin, period / 2);
}

#[test]
fn backend_lateness_and_expired_preparation_history_do_not_tune_preparation() {
    let pps = pkthere_runtime_profile::CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
    for backend_late in [false, true] {
        let (_, mut owner) = schedule(pps, 0, 1, 0);
        let initial_lead = owner.profile.prestage_margin;
        for index in 0..18 {
            let slot = owner.timeline.next_index();
            let deadline = owner
                .anchor
                .monotonic_at(owner.timeline.next_deadline().unwrap())
                .unwrap();
            let after_window = owner
                .anchor
                .monotonic_at(owner.window_end_utc(slot).unwrap())
                .unwrap()
                + Duration::from_nanos(1);
            let mut returned = None;
            let due = owner
                .claim_due_owned(deadline, &mut returned)
                .expect("exact slot");
            if !backend_late && (index == 0 || index == 17) {
                let _terminal = fail_preparation_at(due, deadline);
            } else {
                let _terminal =
                    terminalize_at(due, if backend_late { after_window } else { deadline })
                        .expect("sealed observed terminal");
            }
            owner = returned.expect("exact returned authority");
        }
        assert_eq!(
            owner.profile.prestage_margin, initial_lead,
            "unrelated backend failures or misses outside the history horizon cannot tune preparation"
        );
    }
}

#[test]
#[doc = "pkthere-evidence|execution-domain-capture-no-allocation|ICMP-TIMING-CERTIFICATION-001|production-core|native|net::packet_transaction::pacing::tests::execution_domain_capture_uses_only_bounded_stack_storage"]
#[doc = "pkthere-allocation-supplement|execution-domain-capture-v1"]
fn execution_domain_capture_uses_only_bounded_stack_storage() {
    let (_, allocations) = count_allocations(|| IcmpExecutionIdentityV1::capture(8));
    assert_eq!(
        allocations, 0,
        "forwarding-thread execution-domain binding must not allocate"
    );
}

#[test]
#[doc = "pkthere-evidence|realtime-assigned-slot-overflow-owner-return|ICMP-REALTIME-SLOT-001|production-core|native|net::packet_transaction::pacing::tests::assigned_slot_evidence_overflow_returns_the_exact_unclaimed_schedule"]
fn assigned_slot_evidence_overflow_returns_the_exact_unclaimed_schedule() {
    let origin = Instant::now();
    let anchor = UtcPhaseAnchorV1::modeled(0, origin);
    let schedule =
        IcmpRealtimeScheduleV1::new(10, 0, 1, anchor, origin).expect("worker-zero schedule");
    let schedule = super::with_exhausted_assigned_slot_evidence(schedule);
    let mut returned = None;
    let error = match schedule
        .claim_due_owned_or_restore(origin + Duration::from_millis(100), &mut returned)
    {
        Ok(due) => {
            drop(due);
            panic!("assigned-slot overflow must reject before claiming")
        }
        Err(error) => error,
    };
    let schedule = returned.take().expect("rejection restores exact schedule");
    assert_eq!(error, IcmpRealtimeScheduleErrorV1::DeadlineExhausted);
    assert!(!schedule.claimed_for_test());
    assert_eq!(schedule.audit_evidence().assigned_slots, u64::MAX);
    assert!(returned.is_none());
}

#[test]
#[doc = "pkthere-evidence|realtime-terminal-error-owner-restore|ICMP-REALTIME-SLOT-001|production-core|native|net::packet_transaction::pacing::tests::terminal_evidence_overflow_restores_the_exact_schedule_as_fatal_and_excludes_successor"]
fn terminal_evidence_overflow_restores_the_exact_schedule_as_fatal_and_excludes_successor() {
    let origin = Instant::now();
    let anchor = UtcPhaseAnchorV1::modeled(0, origin);
    let schedule =
        IcmpRealtimeScheduleV1::new(10, 0, 1, anchor, origin).expect("worker-zero schedule");
    let schedule = super::with_exhausted_preparation_miss_evidence(schedule);
    let mut returned = None;
    let due = schedule
        .claim_due_owned(origin + Duration::from_millis(100), &mut returned)
        .expect("claim exact due slot");
    assert_eq!(
        due.complete_backend_preparation_rejected(),
        Err(IcmpRealtimeScheduleErrorV1::DeadlineExhausted)
    );
    let mut schedule = returned.take().expect("terminal error restores schedule");
    assert!(schedule.incomplete());
    assert!(schedule.fatal_poll_failure());
    assert_eq!(
        schedule.poll(origin + Duration::from_millis(100)),
        Err(IcmpRealtimeScheduleErrorV1::SlotIdentityMismatch),
        "fatal restored owner excludes a successor claim"
    );
}

#[test]
fn profile_rejects_a_bounded_stage_that_cannot_fit_in_the_release_preparation_window() {
    let mut profile = IcmpRealtimeTimingProfileV1::current();
    profile.stage_bounds[Parse.index()] = Duration::from_nanos(
        1_000_000_000
            / u64::from(pkthere_runtime_profile::CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1)
            / 4,
    );
    assert_eq!(
        profile.validate(
            pkthere_test_support::release_contract::CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1,
            1,
        ),
        Err(IcmpRealtimeScheduleErrorV1::RateConfigurationImpossible)
    );
}

#[test]
fn realtime_bootstrap_rejects_fewer_execution_units_than_workers() {
    assert_eq!(
        validate_runtime_parallelism(8, 2),
        Err(IcmpRealtimeScheduleErrorV1::InsufficientRuntimeParallelism)
    );
    assert_eq!(validate_runtime_parallelism(8, 8), Ok(()));
    assert_eq!(
        validate_runtime_parallelism(0, 8),
        Err(IcmpRealtimeScheduleErrorV1::InsufficientRuntimeParallelism)
    );
}

#[test]
fn utc_anchor_round_trip_preserves_phase() {
    let now = Instant::now();
    let anchor = UtcPhaseAnchorV1::modeled(1_000_000, now);
    let later = now + Duration::from_nanos(500);
    assert_eq!(anchor.utc_at(later), Ok(1_000_500));
    assert_eq!(anchor.monotonic_at(1_000_500), Ok(later));
    assert_eq!(anchor.uncertainty(), Duration::ZERO);
}
