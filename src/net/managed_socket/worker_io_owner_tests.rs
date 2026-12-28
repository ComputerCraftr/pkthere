use super::{
    ActiveIoGuard, ManagedSendFailureV1, ManagedSendLeaseV1, ManagedSendPath, ManagedSocket,
    PreparedManagedBackendSendV1, PreparedWorkerSocketIoOwnerV1, SockAddr, SocketIoLane,
    TopologyAuthorityLeaseV1, WorkerSocketIoOwnerV1,
};
use crate::allocation_test_support::count_allocations;
use crate::net::managed_socket::AssociationOperation::PublishMetadata;
use crate::net::managed_socket::DescriptorRetirementV1;
use crate::net::managed_socket::TopologyReservationV1;
use crate::net::managed_socket::realtime_send::ManagedRealtimePrestageOutcomeV1::{
    Prepared, Rejected,
};
use crate::net::managed_socket::realtime_send::ManagedRealtimeSendV1;
use crate::net::managed_socket::realtime_send::PrestagedManagedRealtimeSendV1;
use crate::net::managed_socket::realtime_send::ReadyManagedRealtimeSendV1;
use crate::net::managed_socket::realtime_send::RejectedManagedRealtimePrestageV1;
use crate::net::managed_socket::realtime_send::ScheduledPrestagedManagedRealtimeSendV1;
use crate::net::managed_socket::realtime_send::modeled_realtime_claim_time_v1;
use crate::net::managed_socket::realtime_send::with_modeled_realtime_claim_time;
use crate::net::managed_socket::test_support::{FakeBackend, fake_socket};
use crate::worker_support::IcmpRealtimeScheduleV1;
use crate::worker_support::IcmpRealtimeTransmitDirectionV1::ClientToUpstream;
use crate::worker_support::UtcPhaseAnchorV1;
use crate::worker_support::with_forced_realtime_poll_failure;
use std::io::IoSlice;
use std::mem::ManuallyDrop;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

#[test]
#[doc = "pkthere-evidence|managed-realtime-preparation-rejection-no-allocation|HOTPATH-ALLOC-001|production-core|native|net::managed_socket::worker_io_owner_tests::realtime_send_rejects_a_slot_owned_by_another_worker_before_backend_entry"]
#[doc = "pkthere-allocation-supplement|managed-realtime-wrong-owner-rejection-v1"]
fn realtime_send_rejects_a_slot_owned_by_another_worker_before_backend_entry() {
    let backend = Arc::new(FakeBackend::default());
    let socket = fake_socket(Arc::clone(&backend));
    let now = Instant::now();
    let anchor = UtcPhaseAnchorV1::modeled(0, now);
    let schedule = IcmpRealtimeScheduleV1::new(10, 1, 2, anchor, now).expect("worker-one schedule");
    let expected_lane = schedule.socket_worker_lane();
    let expected_direction = schedule.transmit_direction();
    let mut schedule = Some(schedule);
    let mut socket_io_owner = PreparedWorkerSocketIoOwnerV1::prepare(&socket, 0)
        .expect("prepare worker-zero socket owner")
        .activate();
    let lease = socket_io_owner
        .acquire_send_lease()
        .expect("acquire worker-zero lease");

    let destination = SockAddr::from(SocketAddr::from((Ipv4Addr::LOCALHOST, 2118)));
    let buffers = [IoSlice::new(b"wrong-lane")];

    let (terminal, allocations) = count_allocations(|| {
        match lease.prestage_realtime_send(
            expected_lane,
            expected_direction,
            &buffers,
            &destination,
        ) {
            Prepared { transaction, .. } => with_modeled_realtime_claim_time(
                transaction,
                modeled_realtime_claim_time_v1(now + Duration::from_millis(100)),
            )
            .bind_schedule(&mut schedule)
            .submit(),
            Rejected { transaction, .. } => transaction.terminalize(),
        }
    });
    assert_eq!(allocations, 0, "wrong-owner preparation allocated");
    let submitted = terminal.syscall_submitted();

    assert!(!submitted, "wrong-lane pairing must not enter the backend");
    assert!(
        terminal.into_completion().result().is_err(),
        "wrong-lane pairing must return sealed backend rejection evidence",
    );
    assert!(schedule.is_some(), "slot must terminalize exactly once");
    {
        let calls = backend.state.lock().expect("fake backend state");
        assert!(
            !calls
                .calls
                .iter()
                .any(|call| matches!(*call, "send" | "send_to")),
            "wrong-lane rejection must precede every socket syscall"
        );
    }
    drop(schedule.take());
    socket_io_owner
        .into_retired_control_plane()
        .expect("retire worker socket owner");
    socket.terminal_release();
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-net-managed-socket-realtime-send-rejectedmanagedrealtimeprestage-drop|drop"]
fn rejected_realtime_prestage_armed_drop_retains_exact_lease_without_allocation() {
    thread::spawn(|| {
        let backend = Arc::new(FakeBackend::default());
        let socket = fake_socket(Arc::clone(&backend));
        let mut socket_owner = PreparedWorkerSocketIoOwnerV1::prepare(&socket, 0)
            .expect("prepare worker-zero socket owner")
            .activate();
        let lease = socket_owner
            .acquire_send_lease()
            .expect("acquire worker-zero lease");
        let destination = SockAddr::from(SocketAddr::from((Ipv4Addr::LOCALHOST, 2143)));
        let buffers = [IoSlice::new(b"rejected-retained")];
        let rejected: RejectedManagedRealtimePrestageV1 =
            match lease.prestage_realtime_send(2, ClientToUpstream, &buffers, &destination) {
                Rejected { transaction, .. } => transaction,
                Prepared { .. } => panic!("foreign lane must reject pre-stage"),
            };
        let ((), allocations) = count_allocations(|| drop(rejected));
        assert_eq!(allocations, 0);
        assert!(matches!(
            socket_owner.acquire_send_lease(),
            Err(error) if error.kind() == std::io::ErrorKind::ResourceBusy
        ));
        std::mem::forget(socket_owner);
        std::mem::forget(socket);
        std::mem::forget(backend);
    })
    .join()
    .expect("rejected pre-stage abandonment isolation thread");
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-net-managed-socket-realtime-send-managedrealtimesend-drop|drop"]
fn realtime_terminal_armed_drop_retains_exact_lease_without_allocation() {
    thread::spawn(|| {
        let backend = Arc::new(FakeBackend::default());
        let socket = fake_socket(Arc::clone(&backend));
        let mut socket_owner = PreparedWorkerSocketIoOwnerV1::prepare(&socket, 0)
            .expect("prepare worker-zero socket owner")
            .activate();
        let lease = socket_owner
            .acquire_send_lease()
            .expect("acquire worker-zero lease");
        let destination = SockAddr::from(SocketAddr::from((Ipv4Addr::LOCALHOST, 2144)));
        let buffers = [IoSlice::new(b"terminal-retained")];
        let terminal: ManagedRealtimeSendV1 =
            match lease.prestage_realtime_send(2, ClientToUpstream, &buffers, &destination) {
                Rejected { transaction, .. } => transaction.terminalize(),
                Prepared { .. } => panic!("foreign lane must reject pre-stage"),
            };
        let ((), allocations) = count_allocations(|| drop(terminal));
        assert_eq!(allocations, 0);
        assert!(matches!(
            socket_owner.acquire_send_lease(),
            Err(error) if error.kind() == std::io::ErrorKind::ResourceBusy
        ));
        std::mem::forget(socket_owner);
        std::mem::forget(socket);
        std::mem::forget(backend);
    })
    .join()
    .expect("realtime terminal abandonment isolation thread");
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-net-managed-socket-realtime-send-readymanagedrealtimesend-drop|drop"]
fn ready_realtime_send_armed_drop_retains_socket_and_due_slot_without_allocation() {
    thread::spawn(|| {
        let backend = Arc::new(FakeBackend::default());
        let socket = fake_socket(Arc::clone(&backend));
        let origin = Instant::now();
        let anchor = UtcPhaseAnchorV1::modeled(0, origin);
        let schedule =
            IcmpRealtimeScheduleV1::new(100, 0, 1, anchor, origin).expect("worker-zero schedule");
        let expected_lane = schedule.socket_worker_lane();
        let expected_direction = schedule.transmit_direction();
        let mut returned_schedule = None;
        let mut socket_owner = PreparedWorkerSocketIoOwnerV1::prepare(&socket, 0)
            .expect("prepare worker-zero socket owner")
            .activate();
        let lease = socket_owner
            .acquire_send_lease()
            .expect("acquire worker-zero lease");
        let destination = SockAddr::from(SocketAddr::from((Ipv4Addr::LOCALHOST, 2145)));
        let buffers = [IoSlice::new(b"ready-retained")];
        let prestaged = match lease.prestage_realtime_send(
            expected_lane,
            expected_direction,
            &buffers,
            &destination,
        ) {
            Prepared { transaction, .. } => transaction,
            Rejected { .. } => panic!("valid realtime pre-stage rejected"),
        };
        let due = schedule
            .claim_due_owned(
                origin + Duration::from_micros(9_900),
                &mut returned_schedule,
            )
            .expect("claim exact due slot");
        let ready: ReadyManagedRealtimeSendV1 = prestaged.bind_due_for_test(due);
        let ((), allocations) = count_allocations(|| drop(ready));
        assert_eq!(allocations, 0);
        assert!(returned_schedule.is_none());
        assert!(matches!(
            socket_owner.acquire_send_lease(),
            Err(error) if error.kind() == std::io::ErrorKind::ResourceBusy
        ));
        std::mem::forget(socket_owner);
        std::mem::forget(socket);
        std::mem::forget(backend);
    })
    .join()
    .expect("ready realtime send abandonment isolation thread");
}

#[test]
#[doc = "pkthere-evidence|managed-realtime-send-hotpath-no-allocation|HOTPATH-ALLOC-001|production-core|native|net::managed_socket::worker_io_owner_tests::realtime_prepare_and_successful_submit_allocate_nothing"]
#[doc = "pkthere-allocation-supplement|managed-realtime-successful-submit-v1"]
fn realtime_prepare_and_successful_submit_allocate_nothing() {
    let backend = Arc::new(FakeBackend::default());
    backend
        .state
        .lock()
        .expect("fake backend state")
        .calls
        .reserve_exact(1);
    let socket = fake_socket(Arc::clone(&backend));
    let origin = Instant::now();
    let anchor = UtcPhaseAnchorV1::modeled(0, origin);
    let schedule =
        IcmpRealtimeScheduleV1::new(100, 0, 1, anchor, origin).expect("worker-zero schedule");
    let expected_lane = schedule.socket_worker_lane();
    let expected_direction = schedule.transmit_direction();
    let mut schedule = Some(schedule);
    let mut socket_io_owner = PreparedWorkerSocketIoOwnerV1::prepare(&socket, 0)
        .expect("prepare worker-zero socket owner")
        .activate();
    let lease = socket_io_owner
        .acquire_send_lease()
        .expect("acquire worker-zero lease");
    let destination = SockAddr::from(SocketAddr::from((Ipv4Addr::LOCALHOST, 2120)));
    let buffers = [IoSlice::new(b"allocation-free-realtime-send")];

    let (terminal, allocations) = count_allocations(|| {
        let prestaged = match lease.prestage_realtime_send(
            expected_lane,
            expected_direction,
            &buffers,
            &destination,
        ) {
            Prepared { transaction, .. } => transaction,
            Rejected { transaction, .. } => {
                drop(transaction);
                panic!("prestage worker-zero socket")
            }
        };
        with_modeled_realtime_claim_time(
            prestaged,
            modeled_realtime_claim_time_v1(origin + Duration::from_micros(9_900)),
        )
        .bind_schedule(&mut schedule)
        .submit()
    });
    assert_eq!(
        allocations, 0,
        "successful realtime prepare-and-submit allocated"
    );
    let submitted = terminal.syscall_submitted();
    let backend_completion = terminal.into_completion();
    let result = backend_completion
        .result()
        .as_ref()
        .expect("fake unconnected backend send succeeds");
    assert!(submitted);
    assert_eq!(result.path, ManagedSendPath::Unconnected);
    assert_eq!(result.length, buffers[0].len());
    assert!(schedule.is_some());

    drop(schedule.take());
    socket_io_owner
        .into_retired_control_plane()
        .expect("retire worker socket owner");
    socket.terminal_release();
}

#[test]
#[doc = "pkthere-evidence|managed-realtime-send-failure-hotpath-no-allocation|HOTPATH-ALLOC-001|production-core|native|net::managed_socket::worker_io_owner_tests::realtime_prepare_and_failed_submit_allocate_nothing"]
#[doc = "pkthere-allocation-supplement|managed-realtime-failed-submit-v1"]
fn realtime_prepare_and_failed_submit_allocate_nothing() {
    let backend = Arc::new(FakeBackend::default());
    backend
        .state
        .lock()
        .expect("fake backend state")
        .calls
        .reserve_exact(4);
    let socket = fake_socket(Arc::clone(&backend));
    let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 2121));
    socket
        .connect_unconnected(peer)
        .expect("publish connected fake association");
    backend
        .state
        .lock()
        .expect("fake backend state")
        .destination_required_on_send = true;
    let origin = Instant::now();
    let anchor = UtcPhaseAnchorV1::modeled(0, origin);
    let schedule =
        IcmpRealtimeScheduleV1::new(100, 0, 1, anchor, origin).expect("worker-zero schedule");
    let expected_lane = schedule.socket_worker_lane();
    let expected_direction = schedule.transmit_direction();
    let mut schedule = Some(schedule);
    let mut socket_io_owner = PreparedWorkerSocketIoOwnerV1::prepare(&socket, 0)
        .expect("prepare worker-zero socket owner")
        .activate();
    let lease = socket_io_owner
        .acquire_send_lease()
        .expect("acquire worker-zero lease");
    let destination = SockAddr::from(peer);
    let buffers = [IoSlice::new(b"allocation-free-realtime-failure")];

    let (terminal, allocations) = count_allocations(|| {
        let prestaged = match lease.prestage_realtime_send(
            expected_lane,
            expected_direction,
            &buffers,
            &destination,
        ) {
            Prepared { transaction, .. } => transaction,
            Rejected { transaction, .. } => {
                drop(transaction);
                panic!("prestage worker-zero connected socket")
            }
        };
        with_modeled_realtime_claim_time(
            prestaged,
            modeled_realtime_claim_time_v1(origin + Duration::from_micros(9_900)),
        )
        .bind_schedule(&mut schedule)
        .submit()
    });
    assert_eq!(
        allocations, 0,
        "failed realtime prepare-and-submit allocated"
    );
    let submitted = terminal.syscall_submitted();
    let backend_completion = terminal.into_completion();
    assert!(
        submitted,
        "backend failure still proves one submitted syscall"
    );
    assert!(matches!(
        backend_completion.result(),
        Err(ManagedSendFailureV1::AssociationStale(_))
    ));
    assert!(schedule.is_some());

    drop(schedule.take());
    socket_io_owner
        .into_retired_control_plane()
        .expect("retire worker socket owner");
    socket.terminal_release();
}

#[test]
#[doc = "pkthere-evidence|managed-realtime-poll-failure-finality|ICMP-REALTIME-SLOT-001|production-core|native|net::managed_socket::worker_io_owner_tests::realtime_poll_failure_retains_a_typed_fatal_schedule_and_never_enters_backend"]
#[doc = "pkthere-allocation-supplement|managed-realtime-poll-failure-v1"]
fn realtime_poll_failure_retains_a_typed_fatal_schedule_and_never_enters_backend() {
    let backend = Arc::new(FakeBackend::default());
    let socket = fake_socket(Arc::clone(&backend));
    let origin = Instant::now();
    let anchor = UtcPhaseAnchorV1::modeled(0, origin);
    let schedule =
        IcmpRealtimeScheduleV1::new(100, 0, 1, anchor, origin).expect("worker-zero schedule");
    let expected_lane = schedule.socket_worker_lane();
    let expected_direction = schedule.transmit_direction();
    let mut schedule = Some(with_forced_realtime_poll_failure(schedule));
    let mut socket_owner = PreparedWorkerSocketIoOwnerV1::prepare(&socket, 0)
        .expect("prepare worker socket")
        .activate();
    let lease = socket_owner
        .acquire_send_lease()
        .expect("acquire send lease");
    let destination = SockAddr::from(SocketAddr::from((Ipv4Addr::LOCALHOST, 2141)));
    let buffers = [IoSlice::new(b"fatal-poll-retains-owner")];
    let prestaged = match lease.prestage_realtime_send(
        expected_lane,
        expected_direction,
        &buffers,
        &destination,
    ) {
        Prepared { transaction, .. } => transaction,
        Rejected { transaction, .. } => {
            drop(transaction);
            panic!("production prestage rejected")
        }
    };
    let (terminal, allocations) =
        count_allocations(|| prestaged.bind_schedule(&mut schedule).submit());
    assert_eq!(allocations, 0);
    assert!(!terminal.syscall_submitted());
    assert!(
        schedule
            .as_ref()
            .is_some_and(crate::worker_support::IcmpRealtimeScheduleV1::fatal_poll_failure)
    );
    assert!(
        backend
            .state
            .lock()
            .expect("fake backend state")
            .calls
            .iter()
            .all(|call| !matches!(*call, "send" | "send_to"))
    );
    assert!(
        terminal.into_completion().result().is_err(),
        "fatal poll failure must consume its retained socket through typed completion",
    );
    drop(schedule.take());
    socket_owner
        .into_retired_control_plane()
        .expect("retire worker socket owner");
    socket.terminal_release();
}

#[test]
#[doc = "pkthere-evidence|icmp-realtime-socket-prepared-abandonment|ICMP-TIMING-CERTIFICATION-001|production-core|native|net::managed_socket::worker_io_owner_tests::abandoned_realtime_socket_preparation_retains_authority_and_excludes_a_successor"]
#[doc = "pkthere-allocation-evidence|allocation-drop-net-managed-socket-realtime-send-prestagedmanagedrealtimesend-drop|drop"]
fn abandoned_realtime_socket_preparation_retains_authority_and_excludes_a_successor() {
    thread::spawn(|| {
        let backend = Arc::new(FakeBackend::default());
        let socket = fake_socket(Arc::clone(&backend));
        let now = Instant::now();
        let anchor = UtcPhaseAnchorV1::modeled(0, now);
        let schedule =
            IcmpRealtimeScheduleV1::new(10, 0, 1, anchor, now).expect("worker-zero schedule");
        let mut socket_io_owner = PreparedWorkerSocketIoOwnerV1::prepare(&socket, 0)
            .expect("prepare worker-zero socket owner")
            .activate();
        let lease = socket_io_owner
            .acquire_send_lease()
            .expect("acquire exact socket lease");
        let destination = SockAddr::from(SocketAddr::from((Ipv4Addr::LOCALHOST, 2119)));
        let buffers = [IoSlice::new(b"prepared-not-submitted")];

        let (prestaged, allocations): (PrestagedManagedRealtimeSendV1, usize) =
            count_allocations(|| {
                match lease.prestage_realtime_send(
                    schedule.socket_worker_lane(),
                    schedule.transmit_direction(),
                    &buffers,
                    &destination,
                ) {
                    Prepared { transaction, .. } => transaction,
                    Rejected { .. } => {
                        panic!("exact socket owner should prepare before authorization")
                    }
                }
            });
        assert_eq!(allocations, 0, "socket route pre-stage allocated");
        assert_eq!(schedule.audit_evidence().assigned_slots, 0);
        {
            let calls = backend.state.lock().expect("fake backend state");
            assert!(
                !calls
                    .calls
                    .iter()
                    .any(|call| matches!(*call, "send" | "send_to")),
                "preparation must not enter the platform backend"
            );
        }
        let ((), drop_allocations) = count_allocations(|| drop(prestaged));
        assert_eq!(drop_allocations, 0, "armed prestaged Drop allocated");
        assert_eq!(
            schedule.audit_evidence().assigned_slots,
            0,
            "abandonment cannot fabricate a Due claim or slot finality"
        );
        assert!(matches!(
            socket_io_owner.acquire_send_lease(),
            Err(error) if error.kind() == std::io::ErrorKind::ResourceBusy
        ));
        // Abandonment is process-terminal: do not run normal physical-owner or
        // refcount cleanup under the deliberately retained SocketIo authority.
        std::mem::forget(socket_io_owner);
        std::mem::forget(socket);
        std::mem::forget(backend);
    })
    .join()
    .expect("abandonment isolation thread");
}

#[test]
#[doc = "pkthere-evidence|icmp-realtime-scheduled-abandonment|ICMP-TIMING-CERTIFICATION-001|production-core|native|net::managed_socket::worker_io_owner_tests::abandoned_schedule_bound_realtime_send_retains_socket_and_schedule_without_allocation"]
#[doc = "pkthere-allocation-evidence|allocation-drop-net-managed-socket-realtime-send-scheduledprestagedmanagedrealtimesend-drop|drop"]
fn abandoned_schedule_bound_realtime_send_retains_socket_and_schedule_without_allocation() {
    thread::spawn(|| {
        let backend = Arc::new(FakeBackend::default());
        let socket = fake_socket(Arc::clone(&backend));
        let now = Instant::now();
        let anchor = UtcPhaseAnchorV1::modeled(0, now);
        let schedule =
            IcmpRealtimeScheduleV1::new(10, 0, 1, anchor, now).expect("worker-zero schedule");
        let mut socket_owner = PreparedWorkerSocketIoOwnerV1::prepare(&socket, 0)
            .expect("prepare worker socket")
            .activate();
        let lease = socket_owner
            .acquire_send_lease()
            .expect("acquire exact socket lease");
        let destination = SockAddr::from(SocketAddr::from((Ipv4Addr::LOCALHOST, 2142)));
        let buffers = [IoSlice::new(b"scheduled-not-submitted")];
        let prestaged = match lease.prestage_realtime_send(
            schedule.socket_worker_lane(),
            schedule.transmit_direction(),
            &buffers,
            &destination,
        ) {
            Prepared { transaction, .. } => transaction,
            Rejected { transaction, .. } => {
                drop(transaction);
                panic!("exact socket owner should prestage")
            }
        };
        let mut schedule = Some(schedule);
        let scheduled: ScheduledPrestagedManagedRealtimeSendV1 =
            prestaged.bind_schedule(&mut schedule);
        let ((), allocations) = count_allocations(|| drop(scheduled));
        assert_eq!(allocations, 0, "armed scheduled Drop allocated");
        assert!(schedule.is_some(), "Drop retains the exact schedule slot");
        assert!(matches!(
            socket_owner.acquire_send_lease(),
            Err(error) if error.kind() == std::io::ErrorKind::ResourceBusy
        ));
        std::mem::forget(schedule);
        std::mem::forget(socket_owner);
        std::mem::forget(socket);
        std::mem::forget(backend);
    })
    .join()
    .expect("scheduled abandonment isolation thread");
}

#[test]
fn cancelled_close_cannot_advance_again_before_the_old_io_permit_acknowledges() {
    let socket = fake_socket(Arc::new(FakeBackend::default()));
    let worker_socket = socket.clone();
    let (admitted_tx, admitted_rx) = mpsc::sync_channel(0);
    let (release_tx, release_rx) = mpsc::sync_channel(0);
    let worker = thread::spawn(move || {
        let mut owner = PreparedWorkerSocketIoOwnerV1::prepare(&worker_socket, 0)
            .expect("prepare worker I/O owner")
            .activate();
        let lease = owner
            .acquire_send_lease()
            .expect("admit old-generation I/O permit");
        admitted_tx
            .send(())
            .expect("publish old-generation admission");
        release_rx
            .recv()
            .expect("wait for the control-plane close attempts");
        lease.release();
        owner
            .into_retired_control_plane()
            .expect("retire worker I/O owner");
    });
    admitted_rx
        .recv()
        .expect("wait for old-generation admission");

    assert!(matches!(
        socket.reserve_topology(super::AssociationOperation::PublishMetadata),
        Err(super::ManagedSocketError::TopologyBusy { .. })
    ));
    assert!(matches!(
        socket.reserve_topology(super::AssociationOperation::PublishMetadata),
        Err(super::ManagedSocketError::TopologyBusy { .. })
    ));

    release_tx
        .send(())
        .expect("release old-generation admission");
    worker.join().expect("worker I/O owner thread");
    socket
        .reserve_topology(PublishMetadata)
        .expect("the acknowledged generation permits a later close")
        .rollback()
        .expect("rollback the test reservation");
}

#[test]
fn stable_worker_io_uses_one_prepared_registration_per_generation() {
    let backend = Arc::new(FakeBackend::default());
    let socket = fake_socket(Arc::clone(&backend));
    let destination = SockAddr::from(SocketAddr::from((Ipv4Addr::LOCALHOST, 2116)));
    let mut socket_io_owner = PreparedWorkerSocketIoOwnerV1::prepare(&socket, 0)
        .expect("prepare worker-socket-I/O publication")
        .activate();

    socket_io_owner
        .acquire_send_lease()
        .and_then(|lease| {
            let result = lease
                .send_packet(&[IoSlice::new(b"first")], &destination)
                .map_err(ManagedSendFailureV1::into_test_io);
            lease.release();
            result
        })
        .expect("first owned-descriptor send");
    assert_eq!(
        socket.descriptor_reload_count(SocketIoLane::Worker(0)),
        1,
        "control-plane preparation must populate the uniquely owned cache"
    );
    socket_io_owner
        .acquire_send_lease()
        .and_then(|lease| {
            let result = lease
                .send_packet(&[IoSlice::new(b"second")], &destination)
                .map_err(ManagedSendFailureV1::into_test_io);
            lease.release();
            result
        })
        .expect("second owned-descriptor send");
    assert_eq!(
        socket.descriptor_reload_count(SocketIoLane::Worker(0)),
        1,
        "stable worker-lane reuse must never upgrade or clone the descriptor"
    );
}

#[test]
fn control_plane_prepares_descriptor_ownership_before_worker_activation() {
    let backend = Arc::new(FakeBackend::default());
    let socket = fake_socket(Arc::clone(&backend));
    let destination = SockAddr::from(SocketAddr::from((Ipv4Addr::LOCALHOST, 2115)));

    let prepared = PreparedWorkerSocketIoOwnerV1::prepare(&socket, 0)
        .expect("prepare descriptor ownership on the control plane");
    assert_eq!(
        socket.descriptor_reload_count(SocketIoLane::Worker(0)),
        1,
        "preparation must perform the only descriptor upgrade"
    );

    let mut active = prepared.activate();
    active
        .acquire_send_lease()
        .and_then(|lease| {
            let result = lease
                .send_packet(&[IoSlice::new(b"prepared")], &destination)
                .map_err(ManagedSendFailureV1::into_test_io);
            lease.release();
            result
        })
        .expect("activated prepared cache sends without reconciliation");
    assert_eq!(
        socket.descriptor_reload_count(SocketIoLane::Worker(0)),
        1,
        "worker activation and stable send must not upgrade the descriptor"
    );
    active
        .into_retired_control_plane()
        .expect("retire prepared descriptor owner");
}

#[test]
fn socket_io_owner_lane_rejects_a_second_strong_owner() {
    let socket = fake_socket(Arc::new(FakeBackend::default()));
    let first = PreparedWorkerSocketIoOwnerV1::prepare(&socket, 0)
        .expect("prepare first worker-socket-I/O owner")
        .activate();
    let error = match PreparedWorkerSocketIoOwnerV1::prepare(&socket, 0) {
        Ok(_) => panic!("duplicate worker-socket-I/O owner was accepted"),
        Err(error) => error,
    };
    assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);

    first
        .into_retired_control_plane()
        .expect("release first worker-socket-I/O owner");
    PreparedWorkerSocketIoOwnerV1::prepare(&socket, 0)
        .expect("released worker-socket-I/O lane can be reclaimed")
        .retire_control_plane()
        .expect("retire reclaimed worker-socket-I/O lane");
    socket.terminal_release();
}

#[test]
fn logical_retirement_defers_physical_drop_to_worker_publication_return() {
    let socket = fake_socket(Arc::new(FakeBackend::default()));
    let destination = SockAddr::from(SocketAddr::from((Ipv4Addr::LOCALHOST, 2117)));
    let mut socket_io_owner = PreparedWorkerSocketIoOwnerV1::prepare(&socket, 0)
        .expect("prepare worker-socket-I/O publication")
        .activate();
    socket_io_owner
        .acquire_send_lease()
        .and_then(|lease| {
            let result = lease
                .send_packet(&[IoSlice::new(b"register")], &destination)
                .map_err(ManagedSendFailureV1::into_test_io);
            lease.release();
            result
        })
        .expect("exercise uniquely owned descriptor capability");

    socket
        .reserve_replacement()
        .and_then(TopologyReservationV1::into_retired_for_replacement)
        .and_then(DescriptorRetirementV1::publish_retired)
        .expect("logical retirement must not wait for a worker ACK");
    let error = match socket_io_owner.acquire_send_lease() {
        Ok(_) => panic!("retired publication admitted new I/O"),
        Err(error) => error,
    };
    assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    socket_io_owner
        .into_retired_control_plane()
        .expect("control plane retires the returned old worker resource");
}

#[test]
#[doc = "pkthere-evidence|managed-socket-explicit-refcount-finality|PUBLICATION-NO-ALLOC-001|production-core|native|net::managed_socket::worker_io_owner_tests::managed_socket_terminal_release_is_allocation_free_and_decrements_exactly_once"]
#[doc = "pkthere-allocation-supplement|managed-socket-terminal-refcount-release-v1"]
fn managed_socket_terminal_release_is_allocation_free_and_decrements_exactly_once() {
    let socket = fake_socket(Arc::new(FakeBackend::default()));
    let terminal_owner = socket.clone();
    assert_eq!(Arc::strong_count(&socket.inner), 2);

    let ((), allocations) = count_allocations(|| {
        terminal_owner.terminal_release();
    });

    assert_eq!(allocations, 0);
    assert_eq!(Arc::strong_count(&socket.inner), 1);
    socket.terminal_release();
}

#[test]
#[doc = "pkthere-evidence|managed-socket-abandonment-retains-owner|PUBLICATION-NO-ALLOC-001|production-core|native|net::managed_socket::worker_io_owner_tests::managed_socket_armed_drop_is_allocation_free_and_does_not_finalize_refcount"]
#[doc = "pkthere-allocation-evidence|allocation-drop-net-managed-socket-managedsocket-drop|drop"]
fn managed_socket_armed_drop_is_allocation_free_and_does_not_finalize_refcount() {
    let socket = fake_socket(Arc::new(FakeBackend::default()));
    let abandoned: ManagedSocket = socket.clone();
    assert_eq!(Arc::strong_count(&socket.inner), 2);

    let ((), allocations) = count_allocations(|| drop(abandoned));

    assert_eq!(allocations, 0);
    assert_eq!(
        Arc::strong_count(&socket.inner),
        2,
        "armed Drop must retain the owner instead of mutating the refcount"
    );
    socket.terminal_release();
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-net-managed-socket-worker-io-owner-preparedworkersocketioowner-drop|drop"]
fn prepared_worker_socket_owner_abandonment_is_allocation_free_and_retains_publication_claim() {
    let socket = fake_socket(Arc::new(FakeBackend::default()));
    let prepared: PreparedWorkerSocketIoOwnerV1 =
        PreparedWorkerSocketIoOwnerV1::prepare(&socket, 0).expect("prepare worker owner");

    let ((), allocations) = count_allocations(|| drop(prepared));

    assert_eq!(allocations, 0);
    assert!(matches!(
        PreparedWorkerSocketIoOwnerV1::prepare(&socket, 0),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists
    ));
    std::mem::forget(socket);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-net-managed-socket-worker-io-owner-workersocketioowner-drop|drop"]
fn active_worker_socket_owner_abandonment_is_allocation_free_and_retains_publication_claim() {
    let socket = fake_socket(Arc::new(FakeBackend::default()));
    let owner: WorkerSocketIoOwnerV1 = PreparedWorkerSocketIoOwnerV1::prepare(&socket, 0)
        .expect("prepare worker owner")
        .activate();

    let ((), allocations) = count_allocations(|| drop(owner));

    assert_eq!(allocations, 0);
    assert!(matches!(
        PreparedWorkerSocketIoOwnerV1::prepare(&socket, 0),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists
    ));
    std::mem::forget(socket);
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-net-managed-socket-preparedmanagedbackendsend-drop|drop"]
fn prepared_backend_send_abandonment_is_allocation_free_and_retains_io_authority() {
    thread::spawn(|| {
        let backend = Arc::new(FakeBackend::default());
        let socket = fake_socket(Arc::clone(&backend));
        let mut owner = PreparedWorkerSocketIoOwnerV1::prepare(&socket, 0)
            .expect("prepare worker owner")
            .activate();
        let destination = SockAddr::from(SocketAddr::from((Ipv4Addr::LOCALHOST, 2122)));
        let buffers = [IoSlice::new(b"retained-backend-send")];
        let prepared: PreparedManagedBackendSendV1<'_, '_, '_> = owner
            .acquire_send_lease()
            .expect("acquire exact lease")
            .bind_packet_backend(&buffers, &destination);

        let ((), allocations) = count_allocations(|| drop(prepared));

        assert_eq!(allocations, 0);
        assert!(matches!(
            owner.acquire_send_lease(),
            Err(error) if error.kind() == std::io::ErrorKind::ResourceBusy
        ));
        std::mem::forget(owner);
        std::mem::forget(socket);
        std::mem::forget(backend);
    })
    .join()
    .expect("backend-send abandonment isolation thread");
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-net-managed-socket-topologyauthoritylease-drop|drop"]
fn topology_authority_abandonment_is_allocation_free_and_excludes_successor_io() {
    thread::spawn(|| {
        let socket = fake_socket(Arc::new(FakeBackend::default()));
        let mut owner = PreparedWorkerSocketIoOwnerV1::prepare(&socket, 0)
            .expect("prepare worker owner")
            .activate();
        let ManagedSendLeaseV1 { authority } = owner.acquire_send_lease().expect("acquire lease");
        let authority: TopologyAuthorityLeaseV1<'_> = authority;

        let ((), allocations) = count_allocations(|| drop(authority));

        assert_eq!(allocations, 0);
        assert!(matches!(
            owner.acquire_send_lease(),
            Err(error) if error.kind() == std::io::ErrorKind::ResourceBusy
        ));
        std::mem::forget(owner);
        std::mem::forget(socket);
    })
    .join()
    .expect("topology-authority abandonment isolation thread");
}

#[test]
#[doc = "pkthere-allocation-evidence|allocation-drop-net-managed-socket-activeioguard-drop|drop"]
fn active_io_guard_abandonment_is_allocation_free_and_excludes_successor_io() {
    thread::spawn(|| {
        let socket = fake_socket(Arc::new(FakeBackend::default()));
        let mut owner = PreparedWorkerSocketIoOwnerV1::prepare(&socket, 0)
            .expect("prepare worker owner")
            .activate();
        let ManagedSendLeaseV1 { mut authority } =
            owner.acquire_send_lease().expect("acquire exact lease");
        let active: ActiveIoGuard<'_> = ManuallyDrop::into_inner(
            authority
                ._active_io
                .take()
                .expect("topology authority owns active I/O"),
        );
        let _retained_scope = authority._authority.take();
        drop(authority);

        let ((), allocations) = count_allocations(|| drop(active));

        assert_eq!(allocations, 0);
        assert!(matches!(
            owner.acquire_send_lease(),
            Err(error) if error.kind() == std::io::ErrorKind::ResourceBusy
        ));
        std::mem::forget(owner);
        std::mem::forget(socket);
    })
    .join()
    .expect("active-I/O abandonment isolation thread");
}
