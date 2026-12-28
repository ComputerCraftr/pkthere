use super::tests::{FixedSlotClockV1, fail_preparation_at, schedule};
use super::{IcmpRealtimeScheduleV1, IcmpSlotPollV1, IcmpSlotSubmissionV1, UtcPhaseAnchorV1};
use crate::allocation_test_support::count_allocations;
use pkthere_runtime_profile::{
    CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1, IcmpTimingTuningProfileV1,
    SYNC_SUBMISSION_WINDOW_V1,
};
use std::time::{Duration, Instant};

#[test]
#[doc = "pkthere-evidence|unserviced-guard-causal-feedback|ICMP-TIMING-CERTIFICATION-001|production-core|native|net::packet_transaction::pacing::causal_terminal_tests::unserviced_guard_misses_preserve_deadlines_without_tuning_preparation"]
fn unserviced_guard_misses_preserve_deadlines_without_tuning_preparation() {
    // Exercise the direct guard terminal, attempted-preparation protection,
    // and the independent real preparation-authorization rejection core.
    for preparation_case in 0..4 {
        let (_, mut owner) = schedule(CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1, 0, 1, 0);
        let initial_lead = owner.profile.prestage_margin;
        let guard = owner.profile.slot_guard;
        let observed_lateness = Duration::from_nanos(1);
        for count in 1..=2 {
            let slot = owner.timeline.next_index();
            let deadline = owner
                .anchor
                .monotonic_at(owner.timeline.next_deadline().unwrap())
                .unwrap();
            if preparation_case == 1 {
                owner
                    .timing_capture
                    .observe_for_test(0, &FixedSlotClockV1(deadline - initial_lead));
            } else if preparation_case == 3 {
                owner
                    .timing_capture
                    .observe_for_test(1, &FixedSlotClockV1(deadline));
            }
            let mut returned = None;
            let due = owner.claim_due_owned(deadline, &mut returned).unwrap();
            let (terminal, allocations) = count_allocations(|| {
                if preparation_case == 2 {
                    fail_preparation_at(due, deadline + observed_lateness)
                } else {
                    due.complete_guard_without_prepared_send_for_test(&FixedSlotClockV1(
                        deadline + observed_lateness,
                    ))
                    .unwrap()
                }
            });
            assert_eq!(allocations, 0);
            assert_eq!(terminal, IcmpSlotSubmissionV1::NotSubmitted { slot });
            owner = returned.unwrap();
            assert!(owner.incomplete());
            assert_eq!(owner.evidence.assigned_slots, count);
            assert_eq!(owner.evidence.on_time_submissions, 0);
            assert_eq!(owner.evidence.maximum_lateness_ns, 1);
            assert_eq!(
                owner.timeline.next_index(),
                slot + owner.assignment.stride()
            );
            assert_eq!(owner.profile.slot_guard, guard);
            assert_eq!(owner.profile.submission_jitter, SYNC_SUBMISSION_WINDOW_V1);
            assert!(matches!(
                owner.poll(deadline + observed_lateness).unwrap(),
                IcmpSlotPollV1::BeforeGuard { .. }
            ));
            if preparation_case == 0 {
                assert_eq!(owner.evidence.preparation_misses, 0);
                assert_eq!(owner.evidence.missed_before_service, count);
                assert_eq!(owner.profile.prestage_margin, initial_lead);
            } else {
                assert_eq!(owner.evidence.preparation_misses, count);
                assert_eq!(owner.evidence.missed_before_service, 0);
            }
        }
        if preparation_case != 0 {
            assert_eq!(
                owner.profile.prestage_margin,
                initial_lead
                    + Duration::from_nanos(
                        u64::from(IcmpTimingTuningProfileV1::PREPARATION_INCREASE)
                            * IcmpTimingTuningProfileV1::QUANTUM_NS,
                    )
            );
        }
    }
}

#[test]
fn retained_preparation_cannot_be_reclassified_as_unserviced_guard() {
    let (_, mut owner) = schedule(CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1, 0, 1, 0);
    owner.bind_retained_preparation();
    let deadline = owner
        .anchor
        .monotonic_at(owner.timeline.next_deadline().unwrap())
        .unwrap();
    let mut returned = None;
    let due = owner.claim_due_owned(deadline, &mut returned).unwrap();
    assert!(
        due.complete_guard_without_prepared_send_for_test(&FixedSlotClockV1(deadline))
            .is_err()
    );
    let restored = returned.unwrap();
    assert!(restored.fatal_poll_failure());
    assert_eq!(restored.evidence.missed_before_service, 0);
    assert_eq!(restored.evidence.preparation_misses, 0);
}

#[test]
#[doc = "pkthere-evidence|missed-preparation-before-later-stages|ICMP-TIMING-CERTIFICATION-001|production-core|native|net::packet_transaction::pacing::causal_terminal_tests::missed_preparation_completion_precedes_later_stages_and_tunes_only_actual_attempts"]
fn missed_preparation_completion_precedes_later_stages_and_tunes_only_actual_attempts() {
    for attempted in [false, true] {
        let now = Instant::now();
        let rate = CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;
        let period = Duration::from_nanos(1_000_000_000 / u64::from(rate));
        let mut schedule =
            IcmpRealtimeScheduleV1::new(rate, 0, 1, UtcPhaseAnchorV1::modeled(0, now), now)
                .unwrap();
        let initial_lead = schedule.profile.prestage_margin;
        for count in 1..=2 {
            let slot = schedule.timeline.next_index();
            let deadline = schedule
                .anchor
                .monotonic_at(schedule.timeline.next_deadline().unwrap())
                .unwrap();
            let end = schedule
                .anchor
                .monotonic_at(schedule.window_end_utc(slot).unwrap())
                .unwrap();
            if attempted {
                schedule.bind_retained_preparation();
                schedule
                    .timing_capture
                    .observe_for_test(0, &FixedSlotClockV1(deadline - initial_lead));
                schedule
                    .timing_capture
                    .observe_for_test(1, &FixedSlotClockV1(end + Duration::from_nanos(1)));
                schedule
                    .timing_capture
                    .observe_for_test(5, &FixedSlotClockV1(end + Duration::from_nanos(2)));
            }
            let observed = end + period * 2 + Duration::from_nanos(3);
            assert!(matches!(
                schedule.poll(observed).unwrap(),
                IcmpSlotPollV1::Missed { .. }
            ));
            schedule.acknowledge_missed_slot(slot, observed).unwrap();
            assert_eq!(schedule.evidence.assigned_slots, 3 * count);
            assert_eq!(schedule.evidence.on_time_submissions, 0);
            assert_eq!(
                schedule.evidence.preparation_misses,
                if attempted { count } else { 0 }
            );
            assert_eq!(schedule.evidence.revalidation_late, 0);
            assert_eq!(
                schedule.evidence.missed_before_service,
                if attempted { 2 * count } else { 3 * count }
            );
            assert_eq!(
                schedule.evidence.maximum_lateness_ns,
                observed.duration_since(deadline).as_nanos() as u64
            );
            assert_eq!(schedule.timeline.next_index(), slot + 3);
            assert_eq!(
                schedule.profile.submission_jitter,
                SYNC_SUBMISSION_WINDOW_V1
            );
            assert!(schedule.retained_preparation.is_none());
            assert!(schedule.incomplete());
        }
        assert_eq!(
            schedule.profile.prestage_margin,
            initial_lead
                + if attempted {
                    Duration::from_nanos(u64::from(pkthere_runtime_profile::IcmpTimingTuningProfileV1::PREPARATION_INCREASE)
                * pkthere_runtime_profile::IcmpTimingTuningProfileV1::QUANTUM_NS)
                } else {
                    Duration::ZERO
                }
        );
    }
}
