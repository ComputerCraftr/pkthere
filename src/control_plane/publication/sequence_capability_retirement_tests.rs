use super::WorkerSendPublicationCoordinatorV1;
use crate::cli::SupportedProtocol;
use crate::control_plane::{IcmpSequenceControlOwnersV1, pending_control_wake_v1};
use crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1;
use crate::net::packet_transaction::WorkerSendPublicationParticipantV1;
use crate::net::packet_transaction::icmp_pipeline_fixture::publication_participant;
use crate::net::packet_transaction::socket_io_owner_lane_count;
use crate::net::packet_transaction::test_support::unused_manager_with_protocol;
use crate::net::sock_mgr::SocketManager;

#[derive(Clone, Copy)]
enum EnqueueOutcomeV1 {
    FirstLegRejected,
    SecondLegRejected,
    BothLegsAccepted,
}

fn exercise_generation_enqueue(outcome: EnqueueOutcomeV1) {
    let client = IcmpSequenceArenaOwnerV1::new();
    let upstream = IcmpSequenceArenaOwnerV1::new();
    let client_liveness = client.liveness_probe_for_test();
    let upstream_liveness = upstream.liveness_probe_for_test();
    let sequences =
        IcmpSequenceControlOwnersV1::new(vec![client, upstream], vec![[0, 1]], 1).unwrap();
    let (wake, _wake_consumer) = pending_control_wake_v1();
    let mut manager = unused_manager_with_protocol(
        "127.0.0.1:43211".parse().unwrap(),
        socket_io_owner_lane_count(1).unwrap(),
        SupportedProtocol::UDP,
    );

    let participant_count = match outcome {
        EnqueueOutcomeV1::FirstLegRejected => 0,
        EnqueueOutcomeV1::SecondLegRejected => 1,
        EnqueueOutcomeV1::BothLegsAccepted => 2,
    };
    let mut controls = Vec::with_capacity(participant_count);
    let mut workers: Vec<WorkerSendPublicationParticipantV1> =
        Vec::with_capacity(participant_count);
    for c2u in [true, false].into_iter().take(participant_count) {
        let (control, worker) = publication_participant(
            &mut manager,
            c2u,
            wake.clone_for_transfer(),
            sequences.worker_capability_pair(0).unwrap(),
        );
        controls.push(Some(control));
        workers.push(worker);
    }

    let preflight = SocketManager::preflight_reresolve_group_with_addresses(
        std::slice::from_mut(&mut manager),
        std::iter::once(0),
        false,
        false,
        None,
        None,
    )
    .unwrap();
    let mut summaries = SocketManager::begin_reresolve_group_with_preflight(
        std::slice::from_mut(&mut manager),
        preflight,
    )
    .unwrap()
    .publish()
    .unwrap();
    assert_eq!(summaries.len(), 1);

    let mut coordinator = WorkerSendPublicationCoordinatorV1::new(controls);
    coordinator.mark_generation_started().unwrap();
    let result = coordinator.enqueue_generation(&mut summaries, &sequences);
    assert_eq!(
        result.is_ok(),
        matches!(outcome, EnqueueOutcomeV1::BothLegsAccepted)
    );
    sequences.retire_control_plane();

    if workers.is_empty() {
        assert_eq!(client_liveness.arenas_are_live(), [false, false]);
        assert_eq!(upstream_liveness.arenas_are_live(), [false, false]);
    } else {
        assert_eq!(client_liveness.arenas_are_live(), [true, true]);
        assert_eq!(upstream_liveness.arenas_are_live(), [true, true]);
        let mut serving_workers = Vec::with_capacity(workers.len());
        for mut worker in workers.drain(..) {
            serving_workers.push(worker.begin_serving_iteration().unwrap().finish());
            assert_eq!(coordinator.service().unwrap(), 1);
        }
        coordinator.retire_collected_control_plane().unwrap();
        for worker in serving_workers {
            worker.exit().unwrap();
            assert_eq!(coordinator.service().unwrap(), 1);
        }
        coordinator.retire_collected_control_plane().unwrap();
        assert_eq!(client_liveness.arenas_are_live(), [false, false]);
        assert_eq!(upstream_liveness.arenas_are_live(), [false, false]);
    }
    manager.retire_control_plane().unwrap();
    wake.terminal_release();
}

#[test]
fn generation_enqueue_retires_sequence_capabilities_after_first_leg_rejection() {
    exercise_generation_enqueue(EnqueueOutcomeV1::FirstLegRejected);
}

#[test]
fn generation_enqueue_retires_sequence_capabilities_after_second_leg_rejection() {
    exercise_generation_enqueue(EnqueueOutcomeV1::SecondLegRejected);
}

#[test]
fn generation_enqueue_retires_sequence_capabilities_after_both_legs_complete() {
    exercise_generation_enqueue(EnqueueOutcomeV1::BothLegsAccepted);
}
