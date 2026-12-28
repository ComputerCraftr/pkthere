use crate::net::packet_transaction::IcmpRealtimeScheduleV1;
use crate::net::packet_transaction::pacing::IcmpPacketStageV1;
use crate::net::packet_transaction::pacing::tests::FixedSlotClockV1;
use crate::net::packet_transaction::pacing::{
    IcmpSlotAuthorizationFailureV1, IcmpSlotSubmissionV1, UtcPhaseAnchorV1, UtcPhaseRebaseV1,
};
use loom::thread;
use pkthere_runtime_profile::{
    CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1, SYNC_SUBMISSION_WINDOW_V1,
};
use std::time::{Duration, Instant};

#[test]
#[doc = "pkthere-evidence|icmp-realtime-slot-ownership|ICMP-REALTIME-SLOT-001|production-core|loom|net::packet_transaction::pacing::pacing_loom::production_realtime_schedules_preserve_disjoint_owner_authority_at_the_full_per_owner_rate"]
fn production_realtime_schedules_preserve_disjoint_owner_authority_at_the_full_per_owner_rate() {
    loom::model(|| {
        let now = Instant::now();
        let rate = CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
        let period = Duration::from_nanos(super::NANOS_PER_SECOND / u64::from(rate));
        let expected_slot = 9 * u64::from(rate);
        let first = thread::Builder::new()
            .stack_size(4 * 1024 * 1024)
            .spawn(move || {
                let anchor = UtcPhaseAnchorV1::modeled(9_000_000_000, now);
                let construction_time = now.checked_sub(period).expect("modeled construction time");
                let schedule = IcmpRealtimeScheduleV1::new(rate, 0, 2, anchor, construction_time)
                    .expect("worker zero");
                assert_eq!(schedule.worker(), 0);
                assert_eq!(schedule.socket_worker_lane(), 0);
                assert_eq!(
                    schedule.profile.submission_jitter,
                    SYNC_SUBMISSION_WINDOW_V1
                );
                assert_eq!(
                    schedule
                        .anchor
                        .monotonic_at(schedule.timeline.next_deadline().unwrap()),
                    Ok(now)
                );
                let mut returned_schedule = None;
                let attempt = schedule
                    .claim_due_owned(now, &mut returned_schedule)
                    .expect("claim worker zero");
                let preparation_completed_at = attempt.modeled_preparation_completion();
                match attempt.authorize_syscall_at(preparation_completed_at) {
                    Ok(authorized) => authorized
                        .enter_backend_with_clock(&FixedSlotClockV1(now))
                        .expect("enter worker zero backend")
                        .complete_after_backend_return()
                        .expect("complete worker zero"),
                    Err(IcmpSlotAuthorizationFailureV1::WindowExpired { submission, .. }) => {
                        submission
                    }
                    Err(IcmpSlotAuthorizationFailureV1::PreparationGuardClosed {
                        submission,
                        ..
                    }) => submission,
                    Err(IcmpSlotAuthorizationFailureV1::Invariant(error)) => {
                        panic!("worker zero authorization invariant: {error:?}")
                    }
                }
            })
            .expect("spawn worker-zero schedule actor");
        let second = thread::Builder::new()
            .stack_size(4 * 1024 * 1024)
            .spawn(move || {
                let anchor = UtcPhaseAnchorV1::modeled(9_000_000_000, now);
                let construction_time = now.checked_sub(period).expect("modeled construction time");
                let schedule = IcmpRealtimeScheduleV1::new(rate, 1, 2, anchor, construction_time)
                    .expect("worker one");
                assert_eq!(schedule.worker(), 1);
                assert_eq!(schedule.socket_worker_lane(), 2);
                assert_eq!(
                    schedule.profile.submission_jitter,
                    SYNC_SUBMISSION_WINDOW_V1
                );
                assert_eq!(
                    schedule
                        .anchor
                        .monotonic_at(schedule.timeline.next_deadline().unwrap()),
                    Ok(now)
                );
                let mut returned_schedule = None;
                let attempt = schedule
                    .claim_due_owned(now, &mut returned_schedule)
                    .expect("claim worker one");
                let preparation_completed_at = attempt.modeled_preparation_completion();
                match attempt.authorize_syscall_at(preparation_completed_at) {
                    Ok(authorized) => authorized
                        .enter_backend_with_clock(&FixedSlotClockV1(now))
                        .expect("enter worker one backend")
                        .complete_after_backend_return()
                        .expect("complete worker one"),
                    Err(IcmpSlotAuthorizationFailureV1::WindowExpired { submission, .. }) => {
                        submission
                    }
                    Err(IcmpSlotAuthorizationFailureV1::PreparationGuardClosed {
                        submission,
                        ..
                    }) => submission,
                    Err(IcmpSlotAuthorizationFailureV1::Invariant(error)) => {
                        panic!("worker one authorization invariant: {error:?}")
                    }
                }
            })
            .expect("spawn worker-one schedule actor");
        assert!(matches!(
            first.join().expect("worker zero actor"),
            IcmpSlotSubmissionV1::OnTime { slot, .. } if slot == expected_slot
        ));
        assert!(matches!(
            second.join().expect("worker one actor"),
            IcmpSlotSubmissionV1::OnTime { slot, .. } if slot == expected_slot
        ));
    });
}

#[test]
#[doc = "pkthere-evidence|icmp-realtime-missed-slot|ICMP-SLOT-ADMISSION-GUARD-001|production-core|loom|net::packet_transaction::pacing::pacing_loom::production_realtime_schedule_never_catches_up_a_missed_slot"]
fn production_realtime_schedule_never_catches_up_a_missed_slot() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(4 * 1024 * 1024)
            .spawn(|| {
                let now = Instant::now();
                let anchor = UtcPhaseAnchorV1::modeled(0, now);
                let mut schedule =
                    IcmpRealtimeScheduleV1::new(10, 0, 1, anchor, now).expect("schedule");
                assert!(matches!(
                    schedule.poll(now + Duration::from_millis(130)),
                    Ok(crate::net::packet_transaction::IcmpSlotPollV1::Missed { slot: 1 })
                ));
                schedule
                    .acknowledge_missed_slot(1, now + Duration::from_millis(130))
                    .expect("missed slot finality");
                assert!(matches!(
                    schedule.poll(now + Duration::from_millis(130)),
                    Ok(crate::net::packet_transaction::IcmpSlotPollV1::BeforeGuard { .. })
                ));
            })
            .expect("spawn realtime owner actor")
            .join()
            .expect("realtime owner actor");
    });
}

#[test]
#[doc = "pkthere-evidence|icmp-realtime-utc-rebase|ICMP-REALTIME-SLOT-001|production-core|loom|net::packet_transaction::pacing::pacing_loom::production_realtime_schedule_preserves_armed_slot_across_utc_rebase"]
fn production_realtime_schedule_preserves_armed_slot_across_utc_rebase() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(4 * 1024 * 1024)
            .spawn(|| {
                let now = Instant::now();
                let anchor = UtcPhaseAnchorV1::modeled(10_000_000_000, now);
                let construction_time = now
                    .checked_sub(Duration::from_secs(1))
                    .expect("modeled construction time");
                let mut schedule = IcmpRealtimeScheduleV1::new(1, 0, 1, anchor, construction_time)
                    .expect("schedule");
                assert!(
                    schedule
                        .publish_phase_rebase(UtcPhaseRebaseV1::modeled(2, 10_000_000, now))
                        .is_err(),
                    "activated schedule cannot change the absolute timeline"
                );
                let mut returned_schedule = None;
                let attempt = schedule
                    .claim_due_owned(now, &mut returned_schedule)
                    .expect("claim");
                let preparation_completed_at = attempt.modeled_preparation_completion();
                let submission = match attempt.authorize_syscall_at(preparation_completed_at) {
                    Ok(authorized) => authorized
                        .enter_backend_with_clock(&FixedSlotClockV1(now))
                        .expect("enter original backend")
                        .complete_after_backend_return()
                        .expect("complete original phase"),
                    Err(IcmpSlotAuthorizationFailureV1::WindowExpired { submission, .. }) => {
                        submission
                    }
                    Err(IcmpSlotAuthorizationFailureV1::PreparationGuardClosed {
                        submission,
                        ..
                    }) => submission,
                    Err(IcmpSlotAuthorizationFailureV1::Invariant(error)) => {
                        panic!("authorization invariant: {error:?}")
                    }
                };
                let schedule = returned_schedule.expect("schedule authority returned");
                assert!(matches!(
                    submission,
                    IcmpSlotSubmissionV1::OnTime { slot: 10, .. }
                ));
                assert_eq!(schedule.phase_generation(), 1);
            })
            .expect("spawn UTC-rebase schedule actor")
            .join()
            .expect("rebase actor");
    });
}

#[test]
#[doc = "pkthere-evidence|icmp-realtime-late-non-submission|ICMP-REALTIME-SLOT-001|production-core|loom|net::packet_transaction::pacing::pacing_loom::production_realtime_schedule_rejects_late_syscall_before_submission"]
fn production_realtime_schedule_rejects_late_syscall_before_submission() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(4 * 1024 * 1024)
            .spawn(|| {
                let now = Instant::now();
                let anchor = UtcPhaseAnchorV1::modeled(10_000_000_000, now);
                let construction_time = now
                    .checked_sub(Duration::from_secs(2))
                    .expect("modeled construction time");
                let deadline = now
                    .checked_sub(Duration::from_secs(1))
                    .expect("modeled expired deadline");
                let schedule = IcmpRealtimeScheduleV1::new(1, 0, 1, anchor, construction_time)
                    .expect("schedule");
                let mut returned_schedule = None;
                let attempt = schedule
                    .claim_due_owned(deadline, &mut returned_schedule)
                    .expect("claim");
                let submission = match attempt.authorize_syscall_at(now) {
                    Err(IcmpSlotAuthorizationFailureV1::WindowExpired { submission, .. }) => {
                        submission
                    }
                    Err(IcmpSlotAuthorizationFailureV1::PreparationGuardClosed {
                        submission,
                        ..
                    }) => submission,
                    Ok(_) => panic!("expired slot must not authorize a syscall"),
                    Err(IcmpSlotAuthorizationFailureV1::Invariant(error)) => {
                        panic!("late rejection invariant: {error:?}")
                    }
                };
                assert!(returned_schedule.is_some());
                assert!(matches!(
                    submission,
                    IcmpSlotSubmissionV1::NotSubmitted { slot: 9 }
                ));
            })
            .expect("spawn late-slot schedule actor")
            .join()
            .expect("realtime owner actor");
    });
}

#[test]
#[doc = "pkthere-evidence|icmp-slot-consuming-preparation-failure|ICMP-SLOT-CONSUMING-TRANSACTION-001|production-core|loom|net::packet_transaction::pacing::pacing_loom::production_due_slot_consumes_exact_schedule_on_preparation_failure"]
fn production_due_slot_consumes_exact_schedule_on_preparation_failure() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(4 * 1024 * 1024)
            .spawn(|| {
                let now = Instant::now();
                let anchor = UtcPhaseAnchorV1::modeled(0, now);
                let schedule =
                    IcmpRealtimeScheduleV1::new(10, 0, 1, anchor, now).expect("schedule");
                let initial_lead = schedule.profile.prestage_margin;
                let maximum_lead = schedule.profile.maximum_prestage_margin;
                let original_guard = schedule.profile.slot_guard;
                let deadline = now + Duration::from_millis(100);
                let mut returned_schedule = None;
                let attempt = schedule
                    .claim_due_owned(deadline, &mut returned_schedule)
                    .expect("claim");
                let submission = match attempt.authorize_syscall_at(deadline) {
                    Err(IcmpSlotAuthorizationFailureV1::PreparationGuardClosed {
                        submission,
                        ..
                    }) => submission,
                    Err(other) => panic!("unexpected preparation terminal: {other:?}"),
                    Ok(_) => panic!("preparation at the deadline must not authorize a syscall"),
                };
                assert!(matches!(
                    submission,
                    IcmpSlotSubmissionV1::NotSubmitted { .. }
                ));
                let mut schedule = returned_schedule.expect("schedule authority returned");
                assert_eq!(
                    schedule.profile.prestage_margin, initial_lead,
                    "one miss cannot tune preparation before the hysteresis threshold"
                );
                assert!(schedule.profile.prestage_margin <= maximum_lead);
                assert_eq!(schedule.profile.slot_guard, original_guard);
                assert!(matches!(
                    schedule.poll(deadline).expect("future slot"),
                    crate::net::packet_transaction::IcmpSlotPollV1::BeforeGuard { .. }
                ));
                assert_eq!(schedule.audit_evidence().preparation_misses, 1);
                let second_deadline = deadline + Duration::from_millis(100);
                let mut returned = None;
                let second = schedule
                    .claim_due_owned(second_deadline, &mut returned)
                    .expect("claim second exact slot");
                assert!(matches!(
                    second.authorize_syscall_at(second_deadline),
                    Err(IcmpSlotAuthorizationFailureV1::PreparationGuardClosed { .. })
                ));
                let schedule = returned.expect("second terminal returned exact schedule");
                assert_eq!(schedule.audit_evidence().preparation_misses, 2);
                assert!(schedule.profile.prestage_margin > initial_lead);
                assert!(schedule.profile.prestage_margin <= maximum_lead);
                assert_eq!(schedule.profile.slot_guard, original_guard);
            })
            .expect("spawn realtime owner actor")
            .join()
            .expect("realtime owner actor");
    });
}

#[test]
#[should_panic(expected = "weakened split slot finality retained the exact schedule authority")]
#[doc = "pkthere-evidence|icmp-slot-consuming-abandonment-weakened|ICMP-SLOT-CONSUMING-TRANSACTION-001|negative-control|loom|net::packet_transaction::pacing::pacing_loom::weakened_caller_split_slot_finality_retains_schedule_authority"]
fn weakened_caller_split_slot_finality_retains_schedule_authority() {
    loom::model(|| {
        let returned = thread::Builder::new()
            .stack_size(4 * 1024 * 1024)
            .spawn(|| {
                let now = Instant::now();
                let anchor = UtcPhaseAnchorV1::modeled(0, now);
                let schedule =
                    IcmpRealtimeScheduleV1::new(10, 0, 1, anchor, now).expect("schedule");
                let deadline = now + Duration::from_millis(100);
                let mut returned_schedule = None;
                let attempt = schedule
                    .claim_due_owned(deadline, &mut returned_schedule)
                    .expect("claim");

                // Exact weakened fact: the split core lets a caller retain the
                // slot without consuming its lexical terminal owner.
                std::mem::forget(attempt);
                returned_schedule.is_some()
            })
            .expect("spawn weakened slot-finality actor")
            .join()
            .expect("weakened slot-finality actor");
        assert!(
            returned,
            "weakened split slot finality retained the exact schedule authority"
        );
    });
}

#[test]
#[doc = "pkthere-evidence|icmp-realtime-admission-guard|ICMP-SLOT-ADMISSION-GUARD-001|production-core|loom|net::packet_transaction::pacing::pacing_loom::production_realtime_schedule_rejects_packet_stage_that_overlaps_guard"]
fn production_realtime_schedule_rejects_packet_stage_that_overlaps_guard() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(4 * 1024 * 1024)
            .spawn(|| {
                let now = Instant::now();
                let anchor = UtcPhaseAnchorV1::modeled(0, now);
                let mut schedule =
                    IcmpRealtimeScheduleV1::new(10, 0, 1, anchor, now).expect("schedule");
                let deadline = schedule
                    .anchor
                    .monotonic_at(
                        schedule
                            .timeline
                            .next_deadline()
                            .expect("assigned deadline"),
                    )
                    .expect("monotonic deadline");
                for stage in IcmpPacketStageV1::ALL {
                    let cutoff = deadline
                        .checked_sub(
                            schedule.profile.slot_guard + schedule.profile.stage_bound(stage),
                        )
                        .expect("bounded stage admission cutoff");
                    assert!(
                        schedule
                            .permits_packet_stage(stage, cutoff - Duration::from_nanos(1))
                            .expect("bounded stage before guard")
                    );
                    for at in [cutoff, cutoff + Duration::from_nanos(1)] {
                        assert!(
                            !schedule
                                .permits_packet_stage(stage, at)
                                .expect("stage reaches or overlaps guard")
                        );
                    }
                }
            })
            .expect("spawn packet-stage schedule actor")
            .join()
            .expect("guard actor");
    });
}

#[test]
#[should_panic(expected = "weakened slot admission entered packet work inside the guard")]
#[doc = "pkthere-evidence|icmp-realtime-admission-guard-weakened|ICMP-SLOT-ADMISSION-GUARD-001|negative-control|loom|net::packet_transaction::pacing::pacing_loom::weakened_stage_admission_omits_guard_and_bounded_wcet"]
fn weakened_stage_admission_omits_guard_and_bounded_wcet() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(4 * 1024 * 1024)
            .spawn(|| {
                let now = Instant::now();
                let anchor = UtcPhaseAnchorV1::modeled(0, now);
                let mut schedule =
                    IcmpRealtimeScheduleV1::new(10, 0, 1, anchor, now).expect("schedule");
                let deadline = schedule
                    .anchor
                    .monotonic_at(
                        schedule
                            .timeline
                            .next_deadline()
                            .expect("assigned deadline"),
                    )
                    .expect("monotonic deadline");
                let stage = IcmpPacketStageV1::ALL[0];
                let cutoff = deadline
                    .checked_sub(schedule.profile.slot_guard + schedule.profile.stage_bound(stage))
                    .expect("bounded stage admission cutoff");
                let attempted_at = cutoff + Duration::from_nanos(1);
                assert!(
                    !schedule
                        .permits_packet_stage(stage, attempted_at)
                        .expect("production guarded stage admission")
                );
                // Weakened fact: deadline-only admission omits both the slot
                // guard and the selected stage's bounded WCET.
                let weakened_permits = attempted_at < deadline;
                assert!(
                    !weakened_permits,
                    "weakened slot admission entered packet work inside the guard"
                );
            })
            .expect("spawn weakened guard actor")
            .join()
            .expect("weakened guard actor");
    });
}
