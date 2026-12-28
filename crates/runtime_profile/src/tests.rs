use super::{
    IcmpReadyPublicationProtocolV1, IcmpReserveReplenishmentErrorV1,
    IcmpReserveReplenishmentObservationV1, IcmpSyncReserveErrorV1, IcmpSyncReserveRequestV1,
    OrdinaryIcmpReservePolicyV1,
};
use std::time::Duration;

use super::CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1;

#[test]
fn release_cadence_is_one_thousand_per_sequence_owner() {
    const {
        assert!(CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1 == 1_000);
    }
}

#[test]
fn ordinary_reserve_policy_is_independent_of_synchronized_gap_and_rate() {
    let ordinary = OrdinaryIcmpReservePolicyV1::default_ready_session_target();
    assert_eq!(ordinary, 4);
    for rate in [1, CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1] {
        for seconds in [1, 10, 300, 3_600] {
            let synchronized = IcmpSyncReserveRequestV1::new(rate, Duration::from_secs(seconds))
                .plan()
                .expect("valid synchronized profile");
            assert_eq!(
                synchronized.default_ready_session_target(),
                synchronized.required_ready_sessions
            );
            assert_eq!(
                OrdinaryIcmpReservePolicyV1::default_ready_session_target(),
                ordinary
            );
        }
    }
    assert!(
        IcmpSyncReserveRequestV1::new(u32::MAX, Duration::from_secs(10))
            .plan()
            .is_err()
    );
    assert_eq!(
        OrdinaryIcmpReservePolicyV1::default_ready_session_target(),
        ordinary
    );
}

#[test]
fn synchronized_reserve_uses_the_requested_per_owner_rate_and_complete_ready_gap() {
    assert_eq!(
        IcmpSyncReserveRequestV1::new(
            CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1,
            Duration::from_secs(10),
        )
        .plan()
        .expect("ten-second ready-gap plan")
        .required_ready_sessions,
        3
    );
    assert_eq!(
        IcmpSyncReserveRequestV1::new(
            CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1,
            Duration::from_secs(1),
        )
        .plan()
        .expect("one-second ready-gap plan")
        .required_ready_sessions,
        3
    );
    let plan = IcmpSyncReserveRequestV1::new(
        CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1,
        Duration::from_secs(10),
    )
    .plan()
    .expect("certified reserve plan");
    assert_eq!(
        plan.requested_sequence_pps_per_session_owner,
        CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1
    );
    assert_eq!(
        plan.ready_publication_gap_max,
        Duration::from_millis(10_250)
    );
}

#[test]
fn successful_replacement_bound_covers_the_whole_publication_transaction() {
    assert_eq!(
        IcmpReadyPublicationProtocolV1::SUCCESSFUL_REPLACEMENT_MAX,
        Duration::from_millis(250)
    );
    assert_eq!(
        IcmpReadyPublicationProtocolV1::retry_backoff(),
        IcmpReadyPublicationProtocolV1::RETRY_SCHEDULING_MAX,
        "production retry scheduling may not exceed its certified stage"
    );
}

#[test]
fn automatic_synchronized_target_uses_only_its_derived_runway() {
    for (seconds, expected) in [(1, 3), (10, 3), (300, 7)] {
        let plan = IcmpSyncReserveRequestV1::new(
            CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1,
            Duration::from_secs(seconds),
        )
        .plan()
        .expect("ready reserve profile");
        assert_eq!(plan.default_ready_session_target(), expected);
        assert!(plan.default_ready_session_target() >= plan.required_ready_sessions);
    }
}

#[test]
fn more_than_one_complete_timeout_is_rejected() {
    assert_eq!(
        IcmpSyncReserveRequestV1::with_complete_timeout_count(
            CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1,
            Duration::from_secs(1),
            2,
        )
        .plan(),
        Err(IcmpSyncReserveErrorV1::UnsupportedCompleteTimeoutCount)
    );
}

#[test]
fn rates_above_the_v1_per_owner_peak_fail_closed() {
    assert_eq!(
        IcmpSyncReserveRequestV1::new(
            CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1 + 1,
            Duration::from_secs(1),
        )
        .plan(),
        Err(IcmpSyncReserveErrorV1::RequestedRateExceedsCertifiedPeak)
    );
}

#[test]
fn zero_sequence_rate_is_not_a_synchronized_reserve_contract() {
    assert_eq!(
        IcmpSyncReserveRequestV1::new(0, Duration::from_secs(1)).plan(),
        Err(IcmpSyncReserveErrorV1::ZeroRequestedSequenceRate)
    );
}

#[test]
#[doc = "pkthere-evidence|icmp-reserve-replenishment-certification|ICMP-SESSION-RESERVE-CAPACITY-001|production-core|native|tests::sustained_replenishment_recovers_the_full_ready_gap_without_drain_or_unready_handoff"]
fn sustained_replenishment_recovers_the_full_ready_gap_without_drain_or_unready_handoff() {
    let plan = IcmpSyncReserveRequestV1::new(
        CERTIFIED_PEAK_SEQUENCE_PPS_PER_SESSION_OWNER_V1,
        Duration::from_secs(10),
    )
    .plan()
    .expect("certified reserve plan");
    let passing = IcmpReserveReplenishmentObservationV1 {
        measurement_elapsed: Duration::from_millis(10_250),
        ready_publications: 1,
        longest_ready_publication_gap: Duration::from_millis(10_250),
        certified_outage_withheld_for: Duration::from_secs(10),
        successful_replacement_elapsed: Duration::from_millis(250),
        pool_drains: 0,
        unready_handoffs: 0,
    };
    assert_eq!(plan.certify_replenishment(passing), Ok(()));

    let insufficient = IcmpReserveReplenishmentObservationV1 {
        ready_publications: 0,
        ..passing
    };
    assert_eq!(
        plan.certify_replenishment(insufficient),
        Err(IcmpReserveReplenishmentErrorV1::InsufficientSustainedReplenishment)
    );
    let late_recovery = IcmpReserveReplenishmentObservationV1 {
        longest_ready_publication_gap: Duration::from_millis(10_251),
        ..passing
    };
    assert_eq!(
        plan.certify_replenishment(late_recovery),
        Err(IcmpReserveReplenishmentErrorV1::ReadyPublicationGapExceededBound)
    );
    assert_eq!(
        plan.certify_replenishment(IcmpReserveReplenishmentObservationV1 {
            longest_ready_publication_gap: Duration::from_secs(10),
            ..passing
        }),
        Err(IcmpReserveReplenishmentErrorV1::CertifiedOutageNotExercised)
    );
    assert_eq!(
        plan.certify_replenishment(IcmpReserveReplenishmentObservationV1 {
            pool_drains: 1,
            ..passing
        }),
        Err(IcmpReserveReplenishmentErrorV1::PoolDrained)
    );
    assert_eq!(
        plan.certify_replenishment(IcmpReserveReplenishmentObservationV1 {
            unready_handoffs: 1,
            ..passing
        }),
        Err(IcmpReserveReplenishmentErrorV1::UnreadyHandoff)
    );
}
