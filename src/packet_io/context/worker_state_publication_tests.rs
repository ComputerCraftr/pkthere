use crate::allocation_test_support::count_allocations;
use crate::app_runtime::ReceiveWorkspaceDimensionV1;
use crate::cli::SupportedProtocol;
use crate::control_plane::pending_control_wake_v1;
use crate::net::icmp_sequence::IcmpSequenceArenaLivenessProbeV1;
use crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1;
use crate::net::packet_transaction::PacketReceiver;
use crate::net::packet_transaction::receive::RECEIVE_BUFFER_POOL_SIZE_V1;
use crate::net::packet_transaction::test_support::forwarding_handles;
use crate::net::packet_transaction::test_support::unused_manager;
use crate::net::packet_transaction::worker_state_publication::WorkerSendPublicationErrorV1;
use crate::net::packet_transaction::{
    WorkerPublishedSendStateV1, WorkerSendCapabilityV1, WorkerSendPublicationProgressV1,
    worker_send_publication_v1,
};
use crate::net::sock_mgr::ReceiverRole::Upstream;
use crate::net::sock_mgr::SocketManager;
use crate::net::sock_mgr::WorkerSocketBundleV1;
use crate::net::sock_mgr::prepare_receiver_publication_for_test;
use std::net::{Ipv4Addr, UdpSocket};

fn worker_bundle() -> WorkerSocketBundleV1 {
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("bind publication client")
        .local_addr()
        .expect("publication client address");
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("bind publication peer")
        .local_addr()
        .expect("publication peer address");
    forwarding_handles(SupportedProtocol::UDP, client, peer)
}

#[must_use]
struct SequenceFinalityWitnessV1 {
    identities: [u64; 2],
    liveness: [IcmpSequenceArenaLivenessProbeV1; 2],
}

fn published_state() -> (
    WorkerPublishedSendStateV1,
    SocketManager,
    SequenceFinalityWitnessV1,
) {
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("bind publication manager peer")
        .local_addr()
        .expect("publication manager peer address");
    let mut manager = unused_manager(peer);
    let bundle = manager
        .capture_startup_handles()
        .expect("capture publication startup bundle");
    let receiver = PacketReceiver::new(
        manager
            .claim_receiver(Upstream, 0)
            .expect("claim publication receiver"),
        ReceiveWorkspaceDimensionV1::for_test(RECEIVE_BUFFER_POOL_SIZE_V1),
    )
    .expect("activate publication receiver");
    let primary = WorkerSendCapabilityV1::new(false, 0, &bundle).expect("prepare send capability");
    let client_sequence_owner = IcmpSequenceArenaOwnerV1::new();
    let upstream_sequence_owner = IcmpSequenceArenaOwnerV1::new();
    let finality = SequenceFinalityWitnessV1 {
        identities: [
            client_sequence_owner.identity_for_test(),
            upstream_sequence_owner.identity_for_test(),
        ],
        liveness: [
            client_sequence_owner.liveness_probe_for_test(),
            upstream_sequence_owner.liveness_probe_for_test(),
        ],
    };
    let client_sequence = client_sequence_owner.worker_capability();
    let upstream_sequence = upstream_sequence_owner.worker_capability();
    (
        WorkerPublishedSendStateV1::new(
            receiver,
            bundle,
            primary,
            None,
            client_sequence,
            upstream_sequence,
        ),
        manager,
        finality,
    )
}

#[test]
#[doc = "pkthere-evidence|worker-send-publication-physical-ack-native|WORKER-SEND-PUBLICATION-001|production-core|native|net::packet_transaction::context::worker_state_publication_tests::replacement_ack_transfers_old_physical_resources_before_next_generation"]
fn replacement_ack_transfers_old_physical_resources_before_next_generation() {
    let (wake, _wake_consumer) = pending_control_wake_v1();
    let (state, mut manager, old_sequence_finality) = published_state();
    let (control, mut participant) = worker_send_publication_v1(state, wake);
    let client_sequence = IcmpSequenceArenaOwnerV1::new().worker_capability();
    let upstream_sequence = IcmpSequenceArenaOwnerV1::new().worker_capability();
    let replacement = worker_bundle();
    let old_receiver_socket = manager.test_handle_snapshot().io.upstream_sock;
    let receiver = prepare_receiver_publication_for_test(
        &mut manager,
        Upstream,
        &replacement.io.upstream_sock,
    )
    .expect("prepare receiver in the complete worker bundle");
    let transaction = match control
        .begin(
            replacement,
            Some(receiver),
            client_sequence,
            upstream_sequence,
        )
        .into_result()
    {
        Ok(transaction) => transaction,
        Err((_, error, _)) => {
            panic!("begin physical resource publication failed: {error:?}")
        }
    };
    let transaction = match transaction.try_complete().into_result() {
        Ok(progress) => match progress {
            WorkerSendPublicationProgressV1::Pending(transaction) => transaction,
            _ => panic!("publication completed before worker installation"),
        },
        Err((_, error)) => {
            panic!("poll publication before worker installation failed: {error:?}")
        }
    };
    let mut serving = participant
        .begin_serving_iteration()
        .expect("worker installs replacement and publishes ACK");
    let _installed = serving.installed();
    participant = serving.finish();
    let completed = match transaction.try_complete().into_result() {
        Ok(completed) => completed,
        Err((_, error)) => {
            panic!("collect physical ownership ACK failed: {error:?}")
        }
    };
    let WorkerSendPublicationProgressV1::Complete {
        mut control,
        retired,
    } = completed
    else {
        panic!("publication did not transfer old physical resources");
    };
    assert_eq!(
        retired.sequence_identities_for_test(),
        old_sequence_finality.identities,
        "ACK did not return the exact old sequence resources"
    );
    assert!(
        retired.returned_receiver_matches_for_test(&old_receiver_socket),
        "ACK did not return the exact old physical receive descriptor"
    );
    assert!(
        old_sequence_finality
            .liveness
            .iter()
            .all(|probe| probe.arenas_are_live() == [true, true]),
        "worker installation destroyed old physical resources before ACK collection"
    );
    retired
        .retire_control_plane()
        .expect("only control plane retires returned resources");
    assert!(
        old_sequence_finality
            .liveness
            .iter()
            .all(|probe| probe.arenas_are_live() == [false, false]),
        "control-plane ACK retirement did not destroy every returned physical arena"
    );
    participant.exit().expect("publish worker exit");
    let exit = control
        .try_collect_terminal()
        .expect("collect terminal resource return")
        .expect("worker exit transfers installed resources");
    exit.retire_control_plane()
        .expect("control plane retires final installed resources");
}

#[test]
#[doc = "pkthere-allocation-supplement|prepared-worker-publication-and-ack-v1"]
#[doc = "pkthere-evidence|worker-send-publication-no-allocation-native|PUBLICATION-NO-ALLOC-001|production-core|native|net::packet_transaction::context::worker_state_publication_tests::prepared_worker_publication_and_ack_allocate_nothing"]
fn prepared_worker_publication_and_ack_allocate_nothing() {
    let (wake, _wake_consumer) = pending_control_wake_v1();
    let (state, _manager, _old_sequence_finality) = published_state();
    let (control, mut participant) = worker_send_publication_v1(state, wake);
    let replacement = worker_bundle();
    let client_sequence = IcmpSequenceArenaOwnerV1::new().worker_capability();
    let upstream_sequence = IcmpSequenceArenaOwnerV1::new().worker_capability();

    let (completed, allocations) = count_allocations(|| {
        let transaction = match control
            .begin(replacement, None, client_sequence, upstream_sequence)
            .into_result()
        {
            Ok(transaction) => transaction,
            Err(_) => panic!("prepared publication was rejected"),
        };
        let mut serving = participant
            .begin_serving_iteration()
            .unwrap_or_else(|_| panic!("worker could not install prepared publication"));
        let _installed = serving.installed();
        participant = serving.finish();
        transaction
            .try_complete()
            .into_result()
            .unwrap_or_else(|_| panic!("control owner could not collect publication ACK"))
    });
    assert_eq!(
        allocations, 0,
        "prepared publication allocated after startup"
    );
    let WorkerSendPublicationProgressV1::Complete {
        mut control,
        retired,
    } = completed
    else {
        panic!("prepared publication did not collect its ACK");
    };
    let (retirement, retirement_allocations) = count_allocations(|| retired.retire_control_plane());
    retirement.expect("retire returned publication resources");
    assert_eq!(
        retirement_allocations, 0,
        "bound send-backend retirement allocated"
    );
    participant.exit().expect("publish worker exit");
    control
        .try_collect_terminal()
        .expect("collect worker exit")
        .expect("worker exit returns installed resources")
        .retire_control_plane()
        .expect("retire installed resources");
}

#[test]
fn rejected_publication_retires_untransferred_sequence_owners() {
    let (wake, _wake_consumer) = pending_control_wake_v1();
    let (state, _manager, _old_sequence_owners) = published_state();
    let (mut control, participant) = worker_send_publication_v1(state, wake);
    participant.exit().expect("publish worker exit");
    control
        .try_collect_terminal()
        .expect("collect worker exit")
        .expect("worker exit transfers installed resources")
        .retire_control_plane()
        .expect("retire exited resources");

    let client_owner = IcmpSequenceArenaOwnerV1::new();
    let upstream_owner = IcmpSequenceArenaOwnerV1::new();
    let rejected = control.begin(
        worker_bundle(),
        None,
        client_owner.worker_capability(),
        upstream_owner.worker_capability(),
    );
    let Err((_, WorkerSendPublicationErrorV1::ParticipantExited, bundle)) = rejected.into_result()
    else {
        panic!("exited participant accepted a physical publication");
    };
    drop(bundle);
    assert_eq!(client_owner.strong_owner_count_for_test(), 2);
    assert_eq!(upstream_owner.strong_owner_count_for_test(), 2);
}

#[test]
fn installed_packet_borrow_requires_a_serviced_generation_permit() {
    let (wake, _wake_consumer) = pending_control_wake_v1();
    let (state, _manager, _old_sequence_owners) = published_state();
    let (control, mut participant) = worker_send_publication_v1(state, wake);
    let client_sequence = IcmpSequenceArenaOwnerV1::new().worker_capability();
    let upstream_sequence = IcmpSequenceArenaOwnerV1::new().worker_capability();
    let transaction = control
        .begin(worker_bundle(), None, client_sequence, upstream_sequence)
        .into_result()
        .unwrap_or_else(|(_, error, _)| panic!("begin publication failed: {error:?}"));
    let transaction = match transaction.try_complete().into_result() {
        Ok(WorkerSendPublicationProgressV1::Pending(transaction)) => transaction,
        _ => panic!("publication completed without worker service"),
    };

    let mut serving = participant
        .begin_serving_iteration()
        .expect("payload-free boundary installs publication");
    let _packet_resource = serving.installed();
    participant = serving.finish();
    let WorkerSendPublicationProgressV1::Complete {
        mut control,
        retired,
    } = transaction
        .try_complete()
        .into_result()
        .unwrap_or_else(|(_, error)| panic!("collect ACK failed: {error:?}"))
    else {
        panic!("publication did not complete after boundary service");
    };
    retired
        .retire_control_plane()
        .expect("control plane retires old resources");
    participant.exit().expect("publish worker exit");
    control
        .try_collect_terminal()
        .expect("collect worker exit")
        .expect("worker exit transfers resources")
        .retire_control_plane()
        .expect("retire installed resources");
}

#[test]
#[doc = "pkthere-evidence|worker-send-publication-unwind-native|WORKER-RESOURCE-RETURN-001|production-core|native|net::packet_transaction::context::worker_state_publication_tests::worker_unwind_retains_resources_without_running_protocol_cleanup"]
fn worker_unwind_retains_resources_without_running_protocol_cleanup() {
    let (wake, _wake_consumer) = pending_control_wake_v1();
    let (state, _manager, sequence_finality) = published_state();
    let (mut control, participant) = worker_send_publication_v1(state, wake);
    drop(participant);
    assert!(
        control
            .try_collect_terminal()
            .expect("inspect terminal publication")
            .is_none(),
        "abandonment must not run the normal terminal resource-transfer protocol"
    );
    assert!(
        sequence_finality
            .liveness
            .iter()
            .all(|probe| probe.arenas_are_live() == [true, true]),
        "abandonment Drop destroyed retained physical resources"
    );
}

#[test]
#[doc = "pkthere-evidence|worker-send-publication-exit-native|WORKER-RESOURCE-RETURN-001|production-core|native|net::packet_transaction::context::worker_state_publication_tests::normal_worker_exit_is_not_misclassified_as_abandonment"]
fn normal_worker_exit_is_not_misclassified_as_abandonment() {
    let (wake, _wake_consumer) = pending_control_wake_v1();
    let (state, _manager, _old_sequence_owners) = published_state();
    let (mut control, participant) = worker_send_publication_v1(state, wake);
    participant.exit().expect("publish normal worker exit");
    let exit = control
        .try_collect_terminal()
        .expect("collect normal exit")
        .expect("normal exit transferred physical resources");
    exit.retire_control_plane()
        .expect("control plane retires exited resources");
}

#[cfg(all(loom, not(miri), not(target_env = "musl")))]
#[test]
#[doc = "pkthere-evidence|worker-send-publication-concrete-bundle-loom|WORKER-SEND-PUBLICATION-001|production-core|loom|net::packet_transaction::context::worker_state_publication_tests::production_concrete_send_bundle_transfers_old_resources_before_ack"]
fn production_concrete_send_bundle_transfers_old_resources_before_ack() {
    loom::model(|| {
        let owner = loom::thread::Builder::new()
            .name("concrete-send-publication-owner".to_owned())
            .stack_size(1024 * 1024)
            .spawn(|| {
                let (wake, _wake_consumer) = pending_control_wake_v1();
                let (state, mut manager, old_sequence_finality) = published_state();
                let (control, participant) = worker_send_publication_v1(state, wake);
                let replacement = worker_bundle();
                let old_receiver_socket = manager.test_handle_snapshot().io.upstream_sock;
                let receiver = prepare_receiver_publication_for_test(
                    &mut manager,
                    Upstream,
                    &replacement.io.upstream_sock,
                )
                .expect("prepare concrete receiver publication");
                let transaction = control
                    .begin(
                        replacement,
                        Some(receiver),
                        IcmpSequenceArenaOwnerV1::new().worker_capability(),
                        IcmpSequenceArenaOwnerV1::new().worker_capability(),
                    )
                    .into_result()
                    .unwrap_or_else(|(_, error, _)| {
                        panic!("begin concrete publication: {error:?}")
                    });

                let participant =
                    loom::sync::Arc::new(loom::sync::Mutex::new(Some(Box::new(participant))));
                let worker_participant = loom::sync::Arc::clone(&participant);
                let worker = loom::thread::Builder::new()
                    .name("concrete-send-publication-worker".to_owned())
                    .stack_size(1024 * 1024)
                    .spawn(move || {
                        let mut participant = worker_participant
                            .lock()
                            .expect("worker participant lock")
                            .take()
                            .expect("worker participant owner");
                        let mut serving = participant
                            .begin_serving_iteration()
                            .expect("install concrete bundle");
                        let _installed = serving.installed();
                        participant = Box::new(serving.finish());
                        *worker_participant
                            .lock()
                            .expect("worker participant return lock") = Some(participant);
                    })
                    .expect("spawn concrete publication worker");

                let progress = transaction
                    .try_complete()
                    .into_result()
                    .unwrap_or_else(|(_, error)| panic!("collect concrete ACK: {error:?}"));
                worker.join().expect("worker actor");
                let participant = participant
                    .lock()
                    .expect("control participant lock")
                    .take()
                    .expect("returned worker participant");
                let progress = match progress {
                    WorkerSendPublicationProgressV1::Pending(transaction) => transaction
                        .try_complete()
                        .into_result()
                        .unwrap_or_else(|(_, error)| {
                            panic!("collect concrete ACK after install: {error:?}")
                        }),
                    complete => complete,
                };
                let WorkerSendPublicationProgressV1::Complete {
                    mut control,
                    retired,
                } = progress
                else {
                    panic!("concrete publication remained pending after worker installation");
                };
                assert_eq!(
                    retired.sequence_identities_for_test(),
                    old_sequence_finality.identities
                );
                assert!(retired.returned_receiver_matches_for_test(&old_receiver_socket));
                assert!(
                    old_sequence_finality
                        .liveness
                        .iter()
                        .all(|probe| probe.arenas_are_live() == [true, true])
                );
                retired
                    .retire_control_plane()
                    .expect("control plane retires concrete old bundle");
                participant.exit().expect("publish concrete worker exit");
                control
                    .try_collect_terminal()
                    .expect("collect concrete worker exit")
                    .expect("worker exit returns installed concrete bundle")
                    .retire_control_plane()
                    .expect("retire final concrete bundle");
            })
            .expect("spawn concrete publication owner");
        owner.join().expect("concrete publication owner");
    });
}
