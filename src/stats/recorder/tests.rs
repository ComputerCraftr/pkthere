use super::{ProductionStatsSealing, RecorderRuntime, Stats, StatsSealingOwner};
use crate::stats::finality_core::AcceptedStatsPublication;
use crate::stats::publication::StatsControl;
use std::time::{Duration, Instant};

#[test]
fn sealing_wakes_collector_after_marker_was_already_consumed() {
    assert_terminal_wake(false);
}

#[test]
fn abandonment_wakes_collector_after_marker_was_already_consumed() {
    assert_terminal_wake(true);
}

fn assert_terminal_wake(abandon: bool) {
    let (stats, bootstrap) = Stats::bootstrap(1, true).unwrap();
    let receiver = bootstrap.unwrap().receiver.transfer();
    let mut recorder = stats.try_recorder(0).unwrap();
    let RecorderRuntime::Enabled(enabled) = &mut recorder.runtime else {
        panic!("enabled recorder required");
    };
    let generation = enabled.shared.begin_final_flush();
    assert!(matches!(
        receiver.recv_timeout(Duration::ZERO),
        Ok(StatsControl::FlushRequested)
    ));
    let mut owner = ProductionStatsSealing {
        enabled,
        deadline: Instant::now() + Duration::from_secs(1),
    };
    owner.begin_sealing(generation).unwrap();
    owner.drive_sealing_once(generation).unwrap();
    assert!(matches!(
        receiver.recv_timeout(Duration::ZERO),
        Ok(StatsControl::ProducerReady(0))
    ));
    let producer = &owner.enabled.producer;
    let observed = producer.ready_generation();
    let mut last = 0;
    assert!(matches!(
        producer.accept_next(&mut last).unwrap(),
        Some(AcceptedStatsPublication::FlushMarker)
    ));
    assert!(!producer.rearm_notification(observed));
    assert!(!producer.acknowledged(generation).unwrap());
    if abandon {
        owner.abandon_sealing();
    } else {
        owner.finish_sealing(generation).unwrap();
    }
    assert_eq!(stats.final_flush_incomplete(), abandon);
    assert!(producer.acknowledged(generation).unwrap());
    assert!(
        matches!(
            receiver.recv_timeout(Duration::ZERO),
            Ok(StatsControl::ProducerReady(0))
        ),
        "collector lost the terminal wake after draining the marker"
    );
    drop(recorder);
    assert!(matches!(
        receiver.recv_timeout(Duration::ZERO),
        Err(crossbeam_channel::RecvTimeoutError::Timeout)
    ));
}
