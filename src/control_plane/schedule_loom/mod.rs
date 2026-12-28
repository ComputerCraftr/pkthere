use crate::control_plane::schedule::DnsDeadlineOwnerV1;
use std::time::Duration;

#[test]
#[doc = "pkthere-evidence|dns-absolute-deadline|DNS-ABSOLUTE-SCHEDULE-001|production-core|loom|control_plane::schedule_loom::production_dns_deadline_is_utc_aligned"]
fn production_dns_deadline_is_utc_aligned() {
    loom::model(|| {
        loom::thread::spawn(|| {
            let mut owner =
                DnsDeadlineOwnerV1::new(Duration::from_nanos(10), 23).expect("DNS deadline owner");
            assert_eq!(owner.next_utc_ns(), Ok(30));
            assert!(!owner.observe(29).expect("before deadline"));
            assert!(owner.observe(30).expect("at deadline"));
            assert_eq!(owner.next_utc_ns(), Ok(40));
        })
        .join()
        .expect("DNS owner actor");
    });
}

#[test]
#[doc = "pkthere-evidence|dns-deadline-coalescing|DNS-ABSOLUTE-SCHEDULE-001|production-core|loom|control_plane::schedule_loom::production_dns_deadline_skips_late_boundaries_without_catchup"]
fn production_dns_deadline_skips_late_boundaries_without_catchup() {
    loom::model(|| {
        let mut owner =
            DnsDeadlineOwnerV1::new(Duration::from_nanos(10), 0).expect("DNS deadline owner");
        assert!(owner.observe(35).expect("late deadline"));
        assert_eq!(owner.next_utc_ns(), Ok(40));
        assert!(!owner.observe(35).expect("no catchup"));
    });
}

#[test]
#[doc = "pkthere-evidence|dns-deadline-exhaustion|DNS-ABSOLUTE-SCHEDULE-001|production-core|loom|control_plane::schedule_loom::production_dns_deadline_rejects_exhaustion"]
fn production_dns_deadline_rejects_exhaustion() {
    loom::model(|| {
        let result = DnsDeadlineOwnerV1::new(Duration::from_nanos(u64::MAX), u64::MAX);
        assert!(result.is_err());
    });
}

#[test]
#[should_panic(expected = "weakened DNS schedule replayed a missed absolute boundary")]
#[doc = "pkthere-evidence|dns-deadline-coalescing-weakened|DNS-ABSOLUTE-SCHEDULE-001|negative-control|loom|control_plane::schedule_loom::weakened_dns_deadline_without_coalescing_replays_a_missed_boundary"]
fn weakened_dns_deadline_without_coalescing_replays_a_missed_boundary() {
    loom::model(|| {
        let owner =
            DnsDeadlineOwnerV1::new(Duration::from_nanos(10), 0).expect("DNS deadline owner");
        assert!(
            owner
                .weakened_observe_without_coalescing_for_model(35)
                .expect("first late observation")
        );
        assert!(
            !owner
                .weakened_observe_without_coalescing_for_model(35)
                .expect("replayed observation"),
            "weakened DNS schedule replayed a missed absolute boundary"
        );
    });
}
